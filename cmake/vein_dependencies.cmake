# Third-party dependency resolution.
#
# Included from the top-level CMakeLists (root directory scope on purpose:
# find_package() creates imported targets in the current directory, and
# linking vein to them from the root would otherwise fail).
#
# Every dependency is resolved as `find_package(... CONFIG)` first so a parent
# project, vcpkg, conan or a hand-installed tree can provide it; when no
# package is found the pinned upstream fork is fetched with FetchContent.
#
# Both dependencies are the mikay1337 forks:
#   * asmjit - https://github.com/mikay1337/asmjit  (1.25.0)
#   * pepdb  - https://github.com/mikay1337/pepdb   (peview + pdbview, 0.1.0)
#
# ODR matters here: asmjit is consumed by other projects in the same binary
# (see ADR 0003, InsomniaNext/VeilHook), so a copy already present in the build
# must be reused instead of being fetched a second time.

include(FetchContent)

option(VEIN_USE_SYSTEM_ASMJIT "Require an installed asmjit 1.25 package (no FetchContent fallback)" OFF)
option(VEIN_USE_SYSTEM_PEPDB "Require installed peview/pdbview packages (no FetchContent fallback)" OFF)
option(VEIN_FETCH_DEPENDENCIES "Allow the FetchContent fallback when a package is missing" ON)

# Static asmjit: the vein library ships .lib files, so test/consuming
# executables must not depend on asmjit.dll at runtime.
set(ASMJIT_STATIC ON CACHE BOOL "Build asmjit as a static library" FORCE)

set(VEIN_ASMJIT_MIN_VERSION 1.25)
set(VEIN_ASMJIT_REPOSITORY https://github.com/mikay1337/asmjit)
set(VEIN_ASMJIT_GIT_TAG c5e044a02494a0f01c2399940b7cd50e59880d67)  # 1.25.0, no tags upstream

set(VEIN_PEPDB_MIN_VERSION 0.1)
set(VEIN_PEPDB_REPOSITORY https://github.com/mikay1337/pepdb)
set(VEIN_PEPDB_GIT_TAG v0.1.0)

# ---------------------------------------------------------------------------
# asmjit
# ---------------------------------------------------------------------------

# asmjit installs `asmjit-config.cmake` without an accompanying ConfigVersion
# file, so find_package() cannot enforce the version itself. Read the macro
# from the installed header once the target is available.
function(_vein_asmjit_package_version out)
  set(${out} "" PARENT_SCOPE)
  get_target_property(_dirs asmjit::asmjit INTERFACE_INCLUDE_DIRECTORIES)
  if(NOT _dirs)
    return()
  endif()
  foreach(_dir IN LISTS _dirs)
    if(_dir MATCHES "\\$<")
      continue()
    endif()
    set(_header "${_dir}/asmjit/core/build_defs.h")
    if(NOT EXISTS "${_header}")
      continue()
    endif()
    file(STRINGS "${_header}" _line REGEX "define ASMJIT_LIBRARY_VERSION ")
    if(_line MATCHES "ASMJIT_LIBRARY_MAKE_VERSION\\(([0-9]+), *([0-9]+), *([0-9]+)\\)")
      set(${out} "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.${CMAKE_MATCH_3}" PARENT_SCOPE)
    endif()
    return()
  endforeach()
endfunction()

if(NOT TARGET asmjit::asmjit)
  # asmjit installs `asmjit-config.cmake` without an accompanying ConfigVersion
  # file, so a version request here would always fail. Look it up unversioned
  # and verify the version from the installed header below.
  find_package(asmjit CONFIG QUIET)

  if(TARGET asmjit::asmjit)
    _vein_asmjit_package_version(_asmjit_version)
    if(_asmjit_version AND _asmjit_version VERSION_LESS VEIN_ASMJIT_MIN_VERSION)
      message(FATAL_ERROR
        "[vein] asmjit ${_asmjit_version} found at '${asmjit_DIR}' is older than the "
        "required ${VEIN_ASMJIT_MIN_VERSION}; point CMAKE_PREFIX_PATH at 1.25 or uninstall it.")
    endif()
    # Imported targets are SYSTEM by default, which makes MSBuild emit their
    # includes as /external:I after the environment's /I paths. A stale asmjit
    # from vcpkg or a system include dir would then win. Treat them as regular
    # includes so the resolved package is the one that actually compiles.
    set_target_properties(asmjit::asmjit PROPERTIES IMPORTED_NO_SYSTEM TRUE)
    message(STATUS "[vein] using asmjit ${_asmjit_version} package (${asmjit_DIR})")
  endif()
endif()

if(NOT TARGET asmjit::asmjit)
  if(VEIN_USE_SYSTEM_ASMJIT)
    message(FATAL_ERROR
      "[vein] VEIN_USE_SYSTEM_ASMJIT=ON but no asmjit ${VEIN_ASMJIT_MIN_VERSION} package was found.")
  endif()
  if(NOT VEIN_FETCH_DEPENDENCIES)
    message(FATAL_ERROR
      "[vein] no asmjit package found and VEIN_FETCH_DEPENDENCIES=OFF; "
      "install asmjit ${VEIN_ASMJIT_MIN_VERSION} or enable fetching.")
  endif()
  message(STATUS "[vein] fetching asmjit ${VEIN_ASMJIT_GIT_TAG}")
  FetchContent_Declare(
    asmjit
    GIT_REPOSITORY "${VEIN_ASMJIT_REPOSITORY}"
    GIT_TAG "${VEIN_ASMJIT_GIT_TAG}"
    GIT_SHALLOW FALSE
  )
  FetchContent_MakeAvailable(asmjit)
endif()

# ---------------------------------------------------------------------------
# pepdb (peview + pdbview)
# ---------------------------------------------------------------------------

# peview parses PE images for vein::Image, pdbview resolves internal ntdll
# symbols from the target's PDB. Both come from one pepdb build, so they are
# resolved from the same source: mixing a package and a fetched copy would
# duplicate the peview target.
if(NOT TARGET peview::peview)
  find_package(peview ${VEIN_PEPDB_MIN_VERSION} CONFIG QUIET)
endif()
if(VEIN_ENABLE_PEPDB AND NOT TARGET pdbview::pdbview)
  find_package(pdbview ${VEIN_PEPDB_MIN_VERSION} CONFIG QUIET)
endif()

if(TARGET peview::peview AND (NOT VEIN_ENABLE_PEPDB OR TARGET pdbview::pdbview))
  # Same reasoning as asmjit: keep the resolved package ahead of any stale
  # system/vcpkg copy of peview/pdbview headers.
  if(NOT TARGET peview)
    set_target_properties(peview::peview PROPERTIES IMPORTED_NO_SYSTEM TRUE)
  endif()
  if(TARGET pdbview::pdbview)
    set_target_properties(pdbview::pdbview PROPERTIES IMPORTED_NO_SYSTEM TRUE)
  endif()
  message(STATUS "[vein] using pepdb packages (peview_DIR='${peview_DIR}')")
elseif(TARGET peview::peview OR TARGET pdbview::pdbview)
  message(FATAL_ERROR
    "[vein] a partial pepdb installation was found (peview/pdbview): install both "
    "components or neither, or set VEIN_ENABLE_PEPDB=OFF to link without pdbview.")
else()
  if(VEIN_USE_SYSTEM_PEPDB)
    message(FATAL_ERROR
      "[vein] VEIN_USE_SYSTEM_PEPDB=ON but no peview/pdbview ${VEIN_PEPDB_MIN_VERSION} package was found.")
  endif()
  if(NOT VEIN_FETCH_DEPENDENCIES)
    message(FATAL_ERROR
      "[vein] no pepdb package found and VEIN_FETCH_DEPENDENCIES=OFF; "
      "install pepdb ${VEIN_PEPDB_MIN_VERSION} or enable fetching.")
  endif()
  message(STATUS "[vein] fetching pepdb ${VEIN_PEPDB_GIT_TAG}")
  # Upstream defaults build its own test/fuzzer targets; keep them off.
  set(PEPDB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(PEPDB_BUILD_FUZZERS OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(
    pepdb
    GIT_REPOSITORY "${VEIN_PEPDB_REPOSITORY}"
    GIT_TAG "${VEIN_PEPDB_GIT_TAG}"
    GIT_SHALLOW TRUE
  )
  FetchContent_MakeAvailable(pepdb)
endif()
