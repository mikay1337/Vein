cmake_minimum_required(VERSION 3.24)
project(Vein LANGUAGES CXX)

include(FetchContent)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Static asmjit: the vein library ships .lib files, so test/consuming
# executables must not depend on asmjit.dll at runtime.
set(ASMJIT_STATIC ON CACHE BOOL "Build asmjit as a static library" FORCE)
set(BUILD_SHARED_LIBS OFF)

option(VEIN_BUILD_TESTS "Build Vein tests" ON)
option(VEIN_USE_SYSTEM_ASMJIT "Use system asmjit instead of FetchContent" OFF)
option(VEIN_ENABLE_LOG "Compile in the VEIN_LOG* user log macros (std::format)" ON)
# pdbview (vendored pepdb): resolves internal ntdll symbols from PDB files.
# ON by default because the loader-owned TLS path needs it; set OFF to build
# Vein with the legacy hard-coded gate table only.
option(VEIN_ENABLE_PEPDB "Vendor pepdb for PDB-based ntdll symbol resolution" ON)

# asmjit: repo has no releases/tags; pin to a known-good master commit below.
if(NOT VEIN_USE_SYSTEM_ASMJIT)
  FetchContent_Declare(
    asmjit
    GIT_REPOSITORY https://github.com/asmjit/asmjit.git
    GIT_TAG c5e044a02494a0f01c2399940b7cd50e59880d67
    GIT_SHALLOW TRUE
  )
  FetchContent_MakeAvailable(asmjit)
else()
  find_package(asmjit REQUIRED)
endif()

# Vendored thirdparty dependencies (pepdb/pdbview when VEIN_ENABLE_PEPDB).
add_subdirectory(thirdparty)

add_library(vein STATIC)
add_library(vein::vein ALIAS vein)

target_sources(
  vein
  PRIVATE
    src/core/result.cpp
    src/nt/ntdll.cpp
    src/pe/image.cpp
    src/process/process.cpp
    src/process/memory.cpp
    src/process/snapshot.cpp
    src/vein.cpp
    src/injection_host.cpp
    src/loadedr/ntdll_symbols.cpp
    src/codegen/compiler.cpp
    src/remote/deployment.cpp
    src/remote/engine.cpp
)

target_include_directories(
  vein
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_libraries(vein PUBLIC asmjit::asmjit)

# PDB-based ntdll symbol resolution (loader-owned TLS). A static archive does
# not absorb its dependencies, so this must be PUBLIC: every consumer of
# vein.lib links pdbview too (and gets its include dirs from the interface).
if(VEIN_ENABLE_PEPDB)
  target_link_libraries(vein PUBLIC pdbview::pdbview)
  target_compile_definitions(vein PUBLIC VEIN_ENABLE_PEPDB=1)
else()
  target_compile_definitions(vein PUBLIC VEIN_ENABLE_PEPDB=0)
endif()

# VEIN_ENABLE_LOG is PUBLIC because its value changes the meaning of the
# VEIN_LOG* macros in include/vein/core/options.hpp: the library and every
# consumer (tests, downstream apps) must agree.
if(VEIN_ENABLE_LOG)
  target_compile_definitions(vein PUBLIC VEIN_ENABLE_LOG=1)
else()
  target_compile_definitions(vein PUBLIC VEIN_ENABLE_LOG=0)
endif()

if(MSVC)
  target_compile_options(vein PRIVATE /W4 /permissive- /EHsc)
  target_compile_definitions(vein PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
endif()

if(VEIN_BUILD_TESTS)
  enable_testing()
  add_executable(vein_pe_test tests/pe_test.cpp)
  target_link_libraries(vein_pe_test PRIVATE vein)
  add_test(NAME vein_pe_test COMMAND vein_pe_test)

  add_executable(vein_foundation_test tests/foundation_test.cpp)
  target_link_libraries(vein_foundation_test PRIVATE vein)
  add_test(NAME vein_foundation_test COMMAND vein_foundation_test)

  add_executable(vein_codegen_test tests/codegen_test.cpp)
  target_compile_definitions(vein_codegen_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  if(MSVC)
    target_compile_options(vein_codegen_test PRIVATE /W4 /permissive- /EHsc)
  endif()
  target_link_libraries(vein_codegen_test PRIVATE vein)
  add_test(NAME vein_codegen_test COMMAND vein_codegen_test)

  add_executable(vein_execution_test tests/execution_test.cpp)
  target_compile_definitions(vein_execution_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  if(MSVC)
    target_compile_options(vein_execution_test PRIVATE /W4 /permissive- /EHsc)
  endif()
  target_link_libraries(vein_execution_test PRIVATE vein)
  add_test(NAME vein_execution_test COMMAND vein_execution_test)

  add_executable(vein_manual_map_test tests/manual_map_test.cpp)
  target_compile_definitions(vein_manual_map_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  if(MSVC)
    target_compile_options(vein_manual_map_test PRIVATE /W4 /permissive- /EHsc)
  endif()
  target_link_libraries(vein_manual_map_test PRIVATE vein)
  add_test(NAME vein_manual_map_test COMMAND vein_manual_map_test)

  add_executable(vein_hardening_test tests/hardening_test.cpp)
  target_compile_definitions(vein_hardening_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  if(MSVC)
    target_compile_options(vein_hardening_test PRIVATE /W4 /permissive- /EHsc)
  endif()
  target_link_libraries(vein_hardening_test PRIVATE vein)
  add_test(NAME vein_hardening_test COMMAND vein_hardening_test)

  # Per-stage ManualMap modules: each stage runs standalone against a locally
  # mapped fixture image (see tests/mm_module_test.cpp).
  add_executable(vein_mm_module_test tests/mm_module_test.cpp)
  target_compile_definitions(vein_mm_module_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  if(MSVC)
    target_compile_options(vein_mm_module_test PRIVATE /W4 /permissive- /EHsc)
  endif()
  target_link_libraries(vein_mm_module_test PRIVATE vein)
  add_test(NAME vein_mm_module_test COMMAND vein_mm_module_test)

  # Fixture DLLs (native + cross-arch) + dependency wiring for the test above.
  add_subdirectory(tests/fixtures)

  # Stage cross-arch fixture DLLs next to the test exe (test resolves
  # fixtures relative to its exe dir; the cross build happens in the
  # fixtures/ subtree build dir).
  if(CMAKE_GENERATOR_PLATFORM STREQUAL "x64" OR CMAKE_GENERATOR_PLATFORM STREQUAL "X64")
    set(_vein_cross_tag "x86")
  else()
    set(_vein_cross_tag "x64")
  endif()
  set(_vein_cross_dir "${CMAKE_CURRENT_BINARY_DIR}/tests/fixtures/cross_${_vein_cross_tag}")
  add_custom_command(TARGET vein_manual_map_test POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${_vein_cross_dir}/Release/vein_fixture_${_vein_cross_tag}.dll"
      "$<TARGET_FILE_DIR:vein_manual_map_test>/vein_fixture_${_vein_cross_tag}.dll"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${_vein_cross_dir}/Release/vein_fixture_fail_${_vein_cross_tag}.dll"
      "$<TARGET_FILE_DIR:vein_manual_map_test>/vein_fixture_fail_${_vein_cross_tag}.dll"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${_vein_cross_dir}/Release/vein_target_${_vein_cross_tag}.exe"
      "$<TARGET_FILE_DIR:vein_manual_map_test>/vein_target_${_vein_cross_tag}.exe"
    COMMENT "Staging cross-arch fixture DLLs next to vein_manual_map_test")
endif()
