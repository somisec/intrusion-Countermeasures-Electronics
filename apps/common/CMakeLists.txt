# What ice.exe and ice-watch.exe share.
add_library(ice_app STATIC
    archive_text.cpp
    archive_text.h
    arguments.cpp
    arguments.h
    finding.cpp
    finding.h
    finding_filter.cpp
    finding_filter.h
    findings_file.cpp
    findings_file.h
    knowledge_options.cpp
    knowledge_options.h
    notice.cpp
    notice.h
    program_finding.cpp
    program_finding.h
    program_text.cpp
    program_text.h
    script_finding.cpp
    script_finding.h
    startup_text.cpp
    startup_text.h
    watch_options.cpp
    watch_options.h
    wording.cpp
    wording.h
)
target_include_directories(ice_app PUBLIC .)
target_link_libraries(ice_app PUBLIC ice_platform PRIVATE ice_flags)
