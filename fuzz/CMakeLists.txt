# Every parser gets a fuzzer. Run the one for rules for ten minutes on Linux:
#
#     cmake --preset linux-fuzz
#     cmake --build --preset linux-fuzz
#     mkdir -p build/corpus
#     ./build/linux-fuzz/fuzz/rule_fuzzer -max_total_time=600 build/corpus rules
#
# It starts with the real rules and saves everything interesting in build/corpus.
# If it finds a crash, it saves the input that caused it.
foreach(name IN ITEMS
        checked_files_fuzzer file_type_fuzzer program_fuzzer rule_fuzzer scan_messages_fuzzer)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE ice_parsers ice_rule_engine ice_flags)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer)
endforeach()
