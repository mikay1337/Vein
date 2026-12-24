# Third-party dependency resolution.
#
# Included from the top-level CMakeLists (root directory scope, so the targets
# created here are visible to the vein targets).
#
# No find_package(): if asmjit::asmjit / peview::peview / pdbview::pdbview are
# already defined by a parent project, they are reused as-is (one asmjit per
# binary, see ADR 0003). Otherwise the mikay1337 forks are fetched with
# FetchContent and always track the latest upstream commit on their default
# branch:
#   * asmjit - https://github.com/mikay1337/asmjit  (master)
#   * pepdb  - https://github.com/mikay1337/pepdb   (main, peview + pdbview)
#
# Tracking a branch means a fresh configure picks up the newest commit, so
# builds are not pinned. Set VEIN_ASMJIT_GIT_TAG / VEIN_PEPDB_GIT_TAG to a tag
# or commit SHA to freeze a revision.

include(FetchContent)

option(VEIN_FETCH_DEPENDENCIES "Fetch missing dependencies with FetchContent" ON)

# Static asmjit: the vein library ships .lib files, so test/consuming
# executables must not depend on asmjit.dll at runtime.
set(ASMJIT_STATIC ON CACHE BOOL "Build asmjit as a static library" FORCE)

set(VEIN_ASMJIT_REPOSITORY https://github.com/mikay1337/asmjit)
set(VEIN_ASMJIT_GIT_TAG master CACHE STRING
    "asmjit revision to fetch (branch to track, or a tag/commit pin)")
set(VEIN_PEPDB_REPOSITORY https://github.com/mikay1337/pepdb)
set(VEIN_PEPDB_GIT_TAG main CACHE STRING
    "pepdb revision to fetch (branch to track, or a tag/commit pin)")

# A branch or tag can be fetched shallow; a raw commit SHA needs history.
function(_vein_shallow_for out tag)
  set(${out} ON PARENT_SCOPE)
  if(tag MATCHES "^[0-9a-fA-F]{7,40}$")
    set(${out} OFF PARENT_SCOPE)
  endif()
endfunction()

# ---------------------------------------------------------------------------
# asmjit
# ---------------------------------------------------------------------------

if(NOT TARGET asmjit::asmjit)
  if(NOT VEIN_FETCH_DEPENDENCIES)
    message(FATAL_ERROR
      "[vein] asmjit::asmjit is not defined and VEIN_FETCH_DEPENDENCIES=OFF.")
  endif()
  _vein_shallow_for(_vein_asmjit_shallow "${VEIN_ASMJIT_GIT_TAG}")
  message(STATUS "[vein] fetching asmjit ${VEIN_ASMJIT_GIT_TAG} from ${VEIN_ASMJIT_REPOSITORY}")
  FetchContent_Declare(
    asmjit
    GIT_REPOSITORY "${VEIN_ASMJIT_REPOSITORY}"
    GIT_TAG "${VEIN_ASMJIT_GIT_TAG}"
    GIT_SHALLOW "${_vein_asmjit_shallow}"
  )
  FetchContent_MakeAvailable(asmjit)
endif()

# ---------------------------------------------------------------------------
# pepdb (peview + pdbview)
# ---------------------------------------------------------------------------

# peview parses PE images for vein::Image; pdbview resolves internal ntdll
# symbols from the target's PDB. Both come from one pepdb build, so they are
# resolved together: a partial pepdb (peview only) is an error rather than a
# mix of a provided target and a fetched copy.
set(_vein_need_pepdb FALSE)
if(NOT TARGET peview::peview)
  set(_vein_need_pepdb TRUE)
endif()
if(VEIN_ENABLE_PEPDB AND NOT TARGET pdbview::pdbview)
  set(_vein_need_pepdb TRUE)
endif()

if(_vein_need_pepdb)
  if(TARGET peview::peview OR TARGET pdbview::pdbview)
    message(FATAL_ERROR
      "[vein] only one of peview::peview / pdbview::pdbview is defined; provide both "
      "or neither, or set VEIN_ENABLE_PEPDB=OFF to build without pdbview.")
  endif()
  if(NOT VEIN_FETCH_DEPENDENCIES)
    message(FATAL_ERROR
      "[vein] peview::peview is not defined and VEIN_FETCH_DEPENDENCIES=OFF.")
  endif()
  _vein_shallow_for(_vein_pepdb_shallow "${VEIN_PEPDB_GIT_TAG}")
  message(STATUS "[vein] fetching pepdb ${VEIN_PEPDB_GIT_TAG} from ${VEIN_PEPDB_REPOSITORY}")
  # Upstream defaults build its own test/fuzzer targets; keep them off.
  set(PEPDB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(PEPDB_BUILD_FUZZERS OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(
    pepdb
    GIT_REPOSITORY "${VEIN_PEPDB_REPOSITORY}"
    GIT_TAG "${VEIN_PEPDB_GIT_TAG}"
    GIT_SHALLOW "${_vein_pepdb_shallow}"
  )
  FetchContent_MakeAvailable(pepdb)
endif()
