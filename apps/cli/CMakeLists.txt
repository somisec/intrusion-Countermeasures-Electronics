add_executable(ice
    all_rights.cpp
    all_rights.h
    cli.h
    inspect_command.cpp
    inspect_command.h
    main.cpp
    programs_command.cpp
    programs_command.h
    progress_line.h
    quarantine_command.cpp
    quarantine_command.h
    remembered_files.cpp
    remembered_files.h
    scan_command.cpp
    scan_command.h
    scripts_command.cpp
    scripts_command.h
    startup_command.cpp
    startup_command.h
    trust_command.cpp
    trust_command.h
    watch_command.cpp
    watch_command.h
)
ice_program(ice "ICE antivirus on the command line")
target_link_libraries(ice PRIVATE ice_app ice_flags)

# It can't look into files without this one.
add_dependencies(ice ice-worker)
