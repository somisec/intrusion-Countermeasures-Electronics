add_executable(ice
    cli.h
    main.cpp
    scan_command.cpp
    scan_command.h
)
target_compile_definitions(ice PRIVATE ICE_VERSION="${PROJECT_VERSION}")
target_link_libraries(ice PRIVATE ice_platform ice_flags)
