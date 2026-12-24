add_executable(ice
    cli.h
    main.cpp
    quarantine_command.cpp
    quarantine_command.h
    remembered_files.cpp
    remembered_files.h
    scan_command.cpp
    scan_command.h
    trust_command.cpp
    trust_command.h
    watch_command.cpp
    watch_command.h
)
ice_program(ice "ICE antivirus on the command line")
if(ICE_YARA_X)
    set(version "${PROJECT_VERSION} with YARA-X ${YARA_X_VERSION}")
else()
    set(version "${PROJECT_VERSION} without YARA-X")
endif()
target_compile_definitions(ice PRIVATE ICE_VERSION="${version}")
target_link_libraries(ice PRIVATE ice_app ice_flags)
