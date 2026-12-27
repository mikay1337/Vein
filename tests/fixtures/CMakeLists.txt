# Test fixture DLLs (M4): native (same arch as this build) + cross-arch builds
# for testing the opposite-arch fixture from either host build.

if(CMAKE_GENERATOR_PLATFORM STREQUAL "x64" OR CMAKE_GENERATOR_PLATFORM STREQUAL "X64")
  set(_cross_arch "Win32")
  set(_cross_tag "x86")
else()
  set(_cross_arch "x64")
  set(_cross_tag "x64")
endif()

add_library(vein_fixture_native SHARED ${CMAKE_CURRENT_SOURCE_DIR}/fixture_dll.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/fixture.def)
target_compile_definitions(vein_fixture_native PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(vein_fixture_native PRIVATE /GS)
# Test exes live in out/<arch>/Release (CMAKE_BINARY_DIR/<arch is the parent
# of tests/), so fixtures must land at CMAKE_BINARY_DIR/$<CONFIG> -- i.e.
# "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>" resolved against the top-level
# binary dir, NOT relative to this subdir (which put them in tests/Release).
set_target_properties(vein_fixture_native PROPERTIES OUTPUT_NAME "vein_fixture_native"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

add_library(vein_fixture_second_native SHARED ${CMAKE_CURRENT_SOURCE_DIR}/fixture_second_dll.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/fixture_second.def)
target_compile_definitions(vein_fixture_second_native PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(vein_fixture_second_native PRIVATE /GS)
set_target_properties(vein_fixture_second_native PROPERTIES OUTPUT_NAME "vein_fixture_second_native"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

add_library(vein_fixture_fail_native SHARED ${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail_dll.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail.def)
target_compile_definitions(vein_fixture_fail_native PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(vein_fixture_fail_native PRIVATE /GS)
set_target_properties(vein_fixture_fail_native PROPERTIES OUTPUT_NAME "vein_fixture_fail"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

# M9.7 target fixture: trivial long-lived process used as the *target* of an
# injection from the host (same arch and opposite arch via cross/).
add_executable(vein_target_native ${CMAKE_CURRENT_SOURCE_DIR}/fixture_target.cpp)
target_compile_definitions(vein_target_native PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
set_target_properties(vein_target_native PROPERTIES OUTPUT_NAME "vein_target_native"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

# M9.6 fixture: DllMain FALSE + TLS directory (loader-owned TLS adopted before
# the failing DllMain; rollback deferred -> explicit leak-safe error).
add_library(vein_fixture_fail_tls_native SHARED ${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail_tls_dll.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail_tls.def)
target_compile_definitions(vein_fixture_fail_tls_native PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(vein_fixture_fail_tls_native PRIVATE /GS)
set_target_properties(vein_fixture_fail_tls_native PROPERTIES OUTPUT_NAME "vein_fixture_fail_tls"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

# Cross-arch fixture: build the same sources with the opposite platform via
# an explicit cmake configure+build custom command (ExternalProject inherits
# the parent generator platform, so it cannot be used here).
set(_cross_dir "${CMAKE_CURRENT_BINARY_DIR}/cross_${_cross_tag}")
set(_cross_cmake_cache "${_cross_dir}/CMakeCache.txt")
set(_cross_dll "${_cross_dir}/Release/vein_fixture_${_cross_tag}.dll")
set(_cross_fail_dll "${_cross_dir}/Release/vein_fixture_fail_${_cross_tag}.dll")
set(_cross_fail_tls_dll "${_cross_dir}/Release/vein_fixture_fail_tls_${_cross_tag}.dll")
set(_cross_target_exe "${_cross_dir}/Release/vein_target_${_cross_tag}.exe")

add_custom_command(
  OUTPUT "${_cross_dll}" "${_cross_fail_dll}" "${_cross_fail_tls_dll}" "${_cross_target_exe}"
  COMMAND ${CMAKE_COMMAND} -E make_directory "${_cross_dir}"
  COMMAND ${CMAKE_COMMAND} -S "${CMAKE_CURRENT_SOURCE_DIR}/cross" -B "${_cross_dir}"
          -A ${_cross_arch}
          -DFIXTURE_ARCH_TAG=${_cross_tag}
          "-DFIXTURE_SOURCES=${CMAKE_CURRENT_SOURCE_DIR}/fixture_dll.cpp"
          "-DFIXTURE_FAIL_SOURCE=${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail_dll.cpp"
          "-DFIXTURE_DEF=${CMAKE_CURRENT_SOURCE_DIR}/fixture.def"
          "-DFIXTURE_FAIL_DEF=${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail.def"
          "-DFIXTURE_FAIL_TLS_SOURCE=${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail_tls_dll.cpp"
          "-DFIXTURE_FAIL_TLS_DEF=${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail_tls.def"
          "-DFIXTURE_TARGET_SOURCE=${CMAKE_CURRENT_SOURCE_DIR}/fixture_target.cpp"
  COMMAND ${CMAKE_COMMAND} --build "${_cross_dir}" --config Release
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${_cross_dll}" "${CMAKE_BINARY_DIR}/Release/vein_fixture_${_cross_tag}.dll"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${_cross_fail_dll}" "${CMAKE_BINARY_DIR}/Release/vein_fixture_fail_${_cross_tag}.dll"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${_cross_fail_tls_dll}" "${CMAKE_BINARY_DIR}/Release/vein_fixture_fail_tls_${_cross_tag}.dll"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${_cross_target_exe}" "${CMAKE_BINARY_DIR}/Release/vein_target_${_cross_tag}.exe"
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/cross/CMakeLists.txt
          ${CMAKE_CURRENT_SOURCE_DIR}/fixture_dll.cpp
          ${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail_dll.cpp
          ${CMAKE_CURRENT_SOURCE_DIR}/fixture_fail_tls_dll.cpp
          ${CMAKE_CURRENT_SOURCE_DIR}/fixture_target.cpp
  COMMENT "Building cross-arch (${_cross_arch}) fixture DLLs"
  VERBATIM)

add_custom_target(vein_fixture_cross DEPENDS "${_cross_dll}" "${_cross_fail_dll}" "${_cross_fail_tls_dll}" "${_cross_target_exe}")

add_dependencies(vein_manual_map_test vein_fixture_native vein_fixture_fail_native
  vein_fixture_fail_tls_native vein_target_native vein_fixture_cross)
if(TARGET vein_mm_module_test)
  add_dependencies(vein_mm_module_test vein_fixture_native)
endif()
if(TARGET vein_hardening_test)
  add_dependencies(vein_hardening_test vein_fixture_native)
endif()
if(TARGET vein_cli_integration_test)
  add_dependencies(vein_cli_integration_test vein_fixture_second_native)
endif()
