add_executable(ice
    cli.h
    main.cpp
    quarantine_command.cpp
    quarantine_command.h
    scan_command.cpp
    scan_command.h
    trust_command.cpp
    trust_command.h
)
if(ICE_YARA_X)
    set(version "${PROJECT_VERSION} with YARA-X ${YARA_X_VERSION}")
else()
    set(version "${PROJECT_VERSION} without YARA-X")
endif()
target_compile_definitions(ice PRIVATE ICE_VERSION="${version}")
target_link_libraries(ice PRIVATE ice_platform ice_rules ice_flags)

# People often start a program from their Downloads folder, and Windows would look
# for its DLLs there first. Malware could plant a fake wintrust.dll and make every
# signature look genuine. With this flag, ICE only uses the DLLs from System32.
if(MSVC)
    target_link_options(ice PRIVATE /DEPENDENTLOADFLAG:0x800)
endif()
