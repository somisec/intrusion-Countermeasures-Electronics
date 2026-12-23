# What ice.exe shares with the program that will run in the background.
add_library(ice_app STATIC
    arguments.cpp
    arguments.h
    finding.cpp
    finding.h
    knowledge_options.cpp
    knowledge_options.h
    wording.cpp
    wording.h
)
target_include_directories(ice_app PUBLIC .)
target_link_libraries(ice_app
    PUBLIC ice_platform
    PRIVATE ice_rules ice_flags
)
