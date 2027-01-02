# What all programs of ICE share: files with hashes, what ICE remembers, and how it decides
# about a file. No Windows headers in here: the Linux build in GitHub Actions checks that.
add_library(ice_engine STATIC
    include/ice/archive_findings.h
    include/ice/bounded_queue.h
    include/ice/byte_io.h
    include/ice/changed_files.h
    include/ice/checked_files.h
    include/ice/command_line.h
    include/ice/command_tricks.h
    include/ice/file_type.h
    include/ice/hash_list.h
    include/ice/hidden_word.h
    include/ice/knowledge.h
    include/ice/learned_score.h
    include/ice/misleading_name.h
    include/ice/program_info.h
    include/ice/program_news.h
    include/ice/quarantine_record.h
    include/ice/rule_info.h
    include/ice/running_programs.h
    include/ice/scan_messages.h
    include/ice/score.h
    include/ice/sha256.h
    include/ice/shortcut_info.h
    include/ice/signature_info.h
    include/ice/signs.h
    include/ice/started_program.h
    include/ice/verdict.h
    include/ice/windows_reports.h
    src/archive_findings.cpp
    src/byte_io.cpp
    src/changed_files.cpp
    src/checked_files.cpp
    src/command_line.cpp
    src/command_text.cpp
    src/command_text.h
    src/command_tricks.cpp
    src/file_type.cpp
    src/hash_list.cpp
    src/knowledge.cpp
    src/message_parts.h
    src/misleading_name.cpp
    src/program_info.cpp
    src/program_message.cpp
    src/program_news.cpp
    src/quarantine_record.cpp
    src/running_programs.cpp
    src/scan_messages.cpp
    src/score.cpp
    src/sha256.cpp
    src/started_program.cpp
    src/verdict.cpp
    src/windows_reports.cpp
)
target_include_directories(ice_engine PUBLIC include)
target_link_libraries(ice_engine PRIVATE ice_flags)
if(ICE_YARA_X)
    target_compile_definitions(ice_engine PUBLIC ICE_YARA_X)
endif()

# Reads complicated files. Nobody can trust what is in them, so only the worker in the sandbox
# may use this library.
add_library(ice_parsers STATIC
    include/ice/archive_reader.h
    include/ice/contents.h
    include/ice/entropy.h
    include/ice/inflate.h
    include/ice/program_properties.h
    include/ice/program_reader.h
    include/ice/script_text.h
    include/ice/shortcut_reader.h
    include/ice/unpacked_contents.h
    include/ice/zip_reader.h
    src/archive_reader.cpp
    src/entropy.cpp
    src/inflate.cpp
    src/letters.h
    src/old_methods.cpp
    src/names.h
    src/program_properties.cpp
    src/program_reader.cpp
    src/script_text.cpp
    src/shortcut_reader.cpp
    src/signs.cpp
    src/unpacked_contents.cpp
    src/utf8.h
    src/word_puzzle.cpp
    src/word_puzzle.h
    src/zip_reader.cpp
)
target_link_libraries(ice_parsers PUBLIC ice_engine PRIVATE ice_flags)

# Both engines that run rules. The same goes for this library.
add_library(ice_rule_engine STATIC
    include/ice/memory_budget.h
    include/ice/pattern.h
    include/ice/pattern_search.h
    include/ice/rule.h
    include/ice/rule_engine.h
    include/ice/rule_parser.h
    include/ice/rule_set.h
    src/pattern_search.cpp
    src/rule_engine.cpp
    src/rule_parser.cpp
    src/rule_set.cpp
)
target_link_libraries(ice_rule_engine PUBLIC ice_engine PRIVATE ice_flags)
if(ICE_YARA_X)
    target_sources(ice_rule_engine PRIVATE include/ice/yara_x_rules.h src/yara_x_rules.cpp)
    target_link_libraries(ice_rule_engine PRIVATE yara_x)
endif()
