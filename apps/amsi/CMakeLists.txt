# Windows loads this DLL into PowerShell and all other programs that run scripts. So it has nothing
# in it that it doesn't need: no rules, no parser, and only three small files from the rest of ICE.
add_library(ice-amsi MODULE
    "${CMAKE_SOURCE_DIR}/platform/src/accounts.h"
    "${CMAKE_SOURCE_DIR}/platform/src/script_pipe.h"
    "${CMAKE_SOURCE_DIR}/platform/src/unique_handle.h"
    ask_ice.cpp
    ask_ice.h
    ice-amsi.def
    main.cpp
)
ice_program(ice-amsi "ICE antivirus for scripts")
set_target_properties(ice-amsi PROPERTIES PREFIX "")
target_include_directories(ice-amsi PRIVATE "${CMAKE_SOURCE_DIR}/platform/src")
target_compile_definitions(ice-amsi PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(ice-amsi PRIVATE ice_flags advapi32 ole32)

# The same once more for old programs with 32 bits. Only Visual Studio can build both at once.
if(CMAKE_GENERATOR MATCHES "Visual Studio" AND NOT ICE_ONLY_AMSI)
    include(ExternalProject)
    set(folder "${CMAKE_CURRENT_BINARY_DIR}/32-bit")
    ExternalProject_Add(ice-amsi-32
        SOURCE_DIR "${CMAKE_SOURCE_DIR}"
        BINARY_DIR "${folder}"
        CMAKE_GENERATOR "${CMAKE_GENERATOR}"
        CMAKE_GENERATOR_PLATFORM Win32
        CMAKE_ARGS -D ICE_ONLY_AMSI=ON
        BUILD_COMMAND "${CMAKE_COMMAND}" --build "${folder}" --config "$<CONFIG>"
        BUILD_ALWAYS ON
        INSTALL_COMMAND ""
    )
    ExternalProject_Add_Step(ice-amsi-32 put_it_next_to_ice
        COMMAND "${CMAKE_COMMAND}" -E make_directory "$<TARGET_FILE_DIR:ice>"
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${folder}/apps/amsi/$<CONFIG>/ice-amsi.dll" "$<TARGET_FILE_DIR:ice>/ice-amsi-32.dll"
        DEPENDEES build
        ALWAYS ON
    )
endif()
