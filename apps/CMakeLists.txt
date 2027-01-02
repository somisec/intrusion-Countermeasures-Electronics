# What every program of ICE has in common. `description` is the name that Windows shows
# to the user, for example in Task Manager. More icons can follow. The program gets them
# with the numbers 2, 3 and so on, and number 1 is the ice cube. This works for a DLL as well.
function(ice_program program description)
    get_target_property(type ${program} TYPE)
    if(type STREQUAL "EXECUTABLE")
        set(ending "exe")
        set(kind "VFT_APP")
    else()
        set(ending "dll")
        set(kind "VFT_DLL")
    endif()
    set(icons "")
    set(number 1)
    foreach(icon "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/common/ice.ico" ${ARGN})
        string(APPEND icons "${number} ICON \"${icon}\"\n")
        math(EXPR number "${number} + 1")
    endforeach()
    set(resources "${CMAKE_CURRENT_BINARY_DIR}/${program}.rc")
    configure_file("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/common/program.rc.in" "${resources}" @ONLY)
    target_sources(${program} PRIVATE "${resources}")

    # People often start a program from their Downloads folder, and Windows would look
    # for its DLLs there first. Malware could plant a fake wintrust.dll and make every
    # signature look genuine. With this flag, ICE only uses the DLLs from System32.
    if(MSVC)
        target_link_options(${program} PRIVATE /DEPENDENTLOADFLAG:0x800)
    endif()
endfunction()

add_subdirectory(amsi)
if(ICE_ONLY_AMSI)
    return()
endif()
add_subdirectory(common)
add_subdirectory(cli)
add_subdirectory(service)
add_subdirectory(watch)
add_subdirectory(worker)

# The programs look for each other in their own folder.
set_target_properties(ice-service ice-watch ice-worker PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:ice>")
set_target_properties(ice-amsi PROPERTIES LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:ice>")
add_dependencies(ice ice-amsi ice-service)
if(TARGET ice-amsi-32)
    add_dependencies(ice ice-amsi-32)
endif()
