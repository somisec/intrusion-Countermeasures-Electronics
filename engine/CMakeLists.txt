# The scan engine. It takes bytes in and gives a verdict out.
# No Windows headers in here: the Linux build in GitHub Actions checks that.
add_library(ice_engine STATIC
    include/ice/bounded_queue.h
    include/ice/byte_io.h
    include/ice/changed_files.h
    include/ice/checked_files.h
    include/ice/file_type.h
    include/ice/hash_list.h
    include/ice/knowledge.h
    include/ice/memory_budget.h
    include/ice/misleading_name.h
    include/ice/pattern.h
    include/ice/pattern_search.h
    include/ice/quarantine_record.h
    include/ice/rule.h
    include/ice/rule_engine.h
    include/ice/rule_parser.h
    include/ice/rule_set.h
    include/ice/sha256.h
    include/ice/verdict.h
    src/byte_io.cpp
    src/changed_files.cpp
    src/checked_files.cpp
    src/file_type.cpp
    src/hash_list.cpp
    src/knowledge.cpp
    src/misleading_name.cpp
    src/pattern_search.cpp
    src/quarantine_record.cpp
    src/rule_engine.cpp
    src/rule_parser.cpp
    src/rule_set.cpp
    src/sha256.cpp
    src/verdict.cpp
)
target_include_directories(ice_engine PUBLIC include)
target_link_libraries(ice_engine PRIVATE ice_flags)

if(ICE_YARA_X)
    target_sources(ice_engine PRIVATE include/ice/yara_x_rules.h src/yara_x_rules.cpp)
    target_compile_definitions(ice_engine PUBLIC ICE_YARA_X)
    target_link_libraries(ice_engine PRIVATE yara_x)
endif()
