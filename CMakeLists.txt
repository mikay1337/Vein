cmake_minimum_required(VERSION 3.24)
project(Vein VERSION 0.1.0 LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(BUILD_SHARED_LIBS OFF)

option(VEIN_BUILD_TESTS "Build Vein tests" ON)
option(VEIN_BUILD_STATIC "Build the Vein static library" ON)
option(VEIN_BUILD_SHARED "Build the Vein DLL" ON)
option(VEIN_BUILD_CLI "Build the vein.exe static-library CLI" ON)
option(VEIN_ENABLE_LOG "Compile in the VEIN_LOG* user log macros (std::format)" ON)
# pdbview resolves internal ntdll symbols from PDB files. ON by default
# because the loader-owned TLS path needs it; OFF uses the legacy gate table.
option(VEIN_ENABLE_PEPDB "Use pepdb for PDB-based ntdll symbol resolution" ON)

if(NOT VEIN_BUILD_STATIC AND NOT VEIN_BUILD_SHARED)
  message(FATAL_ERROR "At least one of VEIN_BUILD_STATIC or VEIN_BUILD_SHARED must be ON")
endif()
if(VEIN_BUILD_CLI AND NOT VEIN_BUILD_STATIC)
  message(FATAL_ERROR "VEIN_BUILD_CLI requires VEIN_BUILD_STATIC=ON")
endif()
if(VEIN_BUILD_TESTS AND NOT VEIN_BUILD_STATIC)
  message(FATAL_ERROR "VEIN_BUILD_TESTS currently requires VEIN_BUILD_STATIC=ON")
endif()

# Resolve dependencies in one place; FetchContent dependencies also define
# their own install rules, which are included by `cmake --install`.
include(cmake/vein_dependencies.cmake)

set(VEIN_SOURCES
  src/core/options.cpp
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

function(vein_configure_library target)
  target_sources(${target} PRIVATE ${VEIN_SOURCES})
  target_compile_features(${target} PUBLIC cxx_std_23)
  target_include_directories(${target}
    PUBLIC
      $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
      $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}
  )
  target_link_libraries(${target} PRIVATE asmjit::asmjit peview::peview bcrypt)
  if(VEIN_ENABLE_PEPDB)
    target_link_libraries(${target} PRIVATE pdbview::pdbview)
    target_compile_definitions(${target} PUBLIC VEIN_ENABLE_PEPDB=1)
  else()
    target_compile_definitions(${target} PUBLIC VEIN_ENABLE_PEPDB=0)
  endif()
  if(VEIN_ENABLE_LOG)
    target_compile_definitions(${target} PUBLIC VEIN_ENABLE_LOG=1)
  else()
    target_compile_definitions(${target} PUBLIC VEIN_ENABLE_LOG=0)
  endif()
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- /EHsc)
    target_compile_definitions(${target} PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  endif()
endfunction()

set(VEIN_INSTALL_TARGETS)
if(VEIN_BUILD_STATIC)
  add_library(vein STATIC)
  add_library(vein_static ALIAS vein)
  add_library(vein::vein ALIAS vein)
  add_library(vein::static ALIAS vein)
  set_target_properties(vein PROPERTIES EXPORT_NAME static OUTPUT_NAME vein_static)
  target_compile_definitions(vein PUBLIC VEIN_STATIC=1)
  vein_configure_library(vein)
  list(APPEND VEIN_INSTALL_TARGETS vein)
endif()

if(VEIN_BUILD_SHARED)
  add_library(vein_shared SHARED)
  add_library(vein::shared ALIAS vein_shared)
  set_target_properties(vein_shared PROPERTIES EXPORT_NAME shared OUTPUT_NAME vein)
  target_compile_definitions(vein_shared PRIVATE VEIN_BUILDING_LIBRARY=1)
  vein_configure_library(vein_shared)
  list(APPEND VEIN_INSTALL_TARGETS vein_shared)
endif()

if(VEIN_BUILD_CLI)
  add_executable(vein_cli
    tools/vein_cli/arguments.cpp
    tools/vein_cli/main.cpp
    tools/vein_cli/meta_cave.cpp
  )
  set_target_properties(vein_cli PROPERTIES OUTPUT_NAME vein)
  target_include_directories(vein_cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_definitions(vein_cli PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(vein_cli PRIVATE vein_static)
  if(MSVC)
    target_compile_options(vein_cli PRIVATE /W4 /permissive- /EHsc)
  endif()
  install(TARGETS vein_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(VEIN_BUILD_TESTS)
  enable_testing()

  add_executable(vein_pe_test tests/pe_test.cpp)
  target_link_libraries(vein_pe_test PRIVATE vein_static peview::peview)
  add_test(NAME vein_pe_test COMMAND vein_pe_test)

  add_executable(vein_foundation_test tests/foundation_test.cpp)
  target_link_libraries(vein_foundation_test PRIVATE vein_static)
  add_test(NAME vein_foundation_test COMMAND vein_foundation_test)

  add_executable(vein_codegen_test tests/codegen_test.cpp)
  target_include_directories(vein_codegen_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_definitions(vein_codegen_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(vein_codegen_test PRIVATE vein_static asmjit::asmjit)
  add_test(NAME vein_codegen_test COMMAND vein_codegen_test)

  add_executable(vein_execution_test tests/execution_test.cpp)
  target_include_directories(vein_execution_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_definitions(vein_execution_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(vein_execution_test PRIVATE vein_static asmjit::asmjit)
  add_test(NAME vein_execution_test COMMAND vein_execution_test)

  add_executable(vein_manual_map_test tests/manual_map_test.cpp)
  target_include_directories(vein_manual_map_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_definitions(vein_manual_map_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(vein_manual_map_test PRIVATE vein_static asmjit::asmjit)
  add_test(NAME vein_manual_map_test COMMAND vein_manual_map_test)

  add_executable(vein_hardening_test tests/hardening_test.cpp)
  target_include_directories(vein_hardening_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_definitions(vein_hardening_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(vein_hardening_test PRIVATE vein_static)
  add_test(NAME vein_hardening_test COMMAND vein_hardening_test)

  add_executable(vein_mm_module_test tests/mm_module_test.cpp)
  target_include_directories(vein_mm_module_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_definitions(vein_mm_module_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(vein_mm_module_test PRIVATE vein_static asmjit::asmjit)
  add_test(NAME vein_mm_module_test COMMAND vein_mm_module_test)

  add_executable(vein_cli_arguments_test
    tests/cli_arguments_test.cpp
    tools/vein_cli/arguments.cpp
    tools/vein_cli/meta_cave.cpp
  )
  target_include_directories(vein_cli_arguments_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_definitions(vein_cli_arguments_test PRIVATE VEIN_STATIC=1 NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(vein_cli_arguments_test PRIVATE vein_static)
  add_test(NAME vein_cli_arguments_test COMMAND vein_cli_arguments_test)

  if(VEIN_BUILD_CLI)
    add_test(NAME vein_cli_help COMMAND vein_cli -help)
  endif()

  if(VEIN_BUILD_SHARED)
    add_executable(vein_shared_api_test tests/shared_api_test.cpp)
    target_compile_definitions(vein_shared_api_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(vein_shared_api_test PRIVATE vein_shared)
    add_test(NAME vein_shared_api_test COMMAND vein_shared_api_test)
  endif()

  # Native and opposite-architecture integration fixtures.
  add_subdirectory(tests/fixtures)

  if(VEIN_BUILD_CLI)
    add_executable(vein_cli_integration_test tests/cli_integration_test.cpp
      tools/vein_cli/meta_cave.cpp
    )
    target_include_directories(vein_cli_integration_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_compile_definitions(vein_cli_integration_test PRIVATE VEIN_STATIC=1 NOMINMAX WIN32_LEAN_AND_MEAN)
    if(MSVC)
      target_compile_options(vein_cli_integration_test PRIVATE /W4 /permissive- /EHsc)
    endif()
    target_link_libraries(vein_cli_integration_test PRIVATE vein_static)
    add_dependencies(vein_cli_integration_test vein_cli vein_fixture_native vein_fixture_second_native
      vein_target_native)
    add_test(NAME vein_cli_integration_test COMMAND vein_cli_integration_test)
  endif()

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

configure_package_config_file(
  cmake/veinConfig.cmake.in
  "${CMAKE_CURRENT_BINARY_DIR}/veinConfig.cmake"
  INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/vein"
)
write_basic_package_version_file(
  "${CMAKE_CURRENT_BINARY_DIR}/veinConfigVersion.cmake"
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion
)

install(TARGETS ${VEIN_INSTALL_TARGETS}
  EXPORT veinTargets
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
install(DIRECTORY include/vein DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  PATTERN "codegen" EXCLUDE
  PATTERN "loadedr" EXCLUDE
  PATTERN "nt" EXCLUDE
  PATTERN "remote" EXCLUDE
)
install(EXPORT veinTargets
  FILE veinTargets.cmake
  NAMESPACE vein::
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/vein"
)
install(FILES
  "${CMAKE_CURRENT_BINARY_DIR}/veinConfig.cmake"
  "${CMAKE_CURRENT_BINARY_DIR}/veinConfigVersion.cmake"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/vein"
)
install(FILES LICENSE README.md DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/vein")
