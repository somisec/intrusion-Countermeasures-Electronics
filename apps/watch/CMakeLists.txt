# WIN32 means that this is no console program, so no window opens when it starts.
add_executable(ice-watch WIN32
    findings_file.cpp
    findings_file.h
    ice-watch.manifest
    inbox.h
    main.cpp
    tray_window.cpp
    tray_window.h
)
ice_program(ice-watch "ICE antivirus"
    "${CMAKE_CURRENT_SOURCE_DIR}/suspicious.ico"
    "${CMAKE_CURRENT_SOURCE_DIR}/malicious.ico"
)
target_link_libraries(ice-watch PRIVATE ice_app ice_flags comctl32 ole32 shell32)

# ice.exe looks for it in its own folder.
set_target_properties(ice-watch PROPERTIES RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:ice>")
