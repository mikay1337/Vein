insomnia_collect_target_sources(INSOMNIA_INJECTOR_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}")

add_library(Injector STATIC)
target_sources(Injector PRIVATE ${INSOMNIA_INJECTOR_SOURCES})

add_library(InsomniaNext::Injector ALIAS Injector)

insomnia_configure_static_library(Injector "${CMAKE_CURRENT_SOURCE_DIR}/include")

target_link_libraries(
    Injector
    PUBLIC
        InsomniaNext::InsomniaCore
        asmjit::asmjit
)

set_target_properties(
    Injector
    PROPERTIES 
        FOLDER "libs"
        VS_DEBUGGER_WORKING_DIRECTORY "\$(OutDir)"
)