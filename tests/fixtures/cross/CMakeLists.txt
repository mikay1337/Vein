cmake_minimum_required(VERSION 3.24)
project(VeinCrossFixture LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library("vein_fixture_${FIXTURE_ARCH_TAG}" SHARED ${FIXTURE_SOURCES} ${FIXTURE_DEF})
target_compile_definitions("vein_fixture_${FIXTURE_ARCH_TAG}" PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options("vein_fixture_${FIXTURE_ARCH_TAG}" PRIVATE /GS)

add_library("vein_fixture_fail_${FIXTURE_ARCH_TAG}" SHARED ${FIXTURE_FAIL_SOURCE} ${FIXTURE_FAIL_DEF})
target_compile_definitions("vein_fixture_fail_${FIXTURE_ARCH_TAG}" PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options("vein_fixture_fail_${FIXTURE_ARCH_TAG}" PRIVATE /GS)

add_library("vein_fixture_fail_tls_${FIXTURE_ARCH_TAG}" SHARED ${FIXTURE_FAIL_TLS_SOURCE} ${FIXTURE_FAIL_TLS_DEF})
target_compile_definitions("vein_fixture_fail_tls_${FIXTURE_ARCH_TAG}" PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options("vein_fixture_fail_tls_${FIXTURE_ARCH_TAG}" PRIVATE /GS)

add_executable("vein_target_${FIXTURE_ARCH_TAG}" ${FIXTURE_TARGET_SOURCE})
target_compile_definitions("vein_target_${FIXTURE_ARCH_TAG}" PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
