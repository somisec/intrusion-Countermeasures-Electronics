# Every parser gets a fuzzer. Run this one for ten minutes on Linux:
#
#     cmake --preset linux-fuzz
#     cmake --build --preset linux-fuzz
#     mkdir -p build/corpus
#     ./build/linux-fuzz/fuzz/rule_fuzzer -max_total_time=600 build/corpus rules
#
# It starts with the real rules and saves everything interesting in build/corpus.
# If it finds a crash, it saves the input that caused it.
add_executable(rule_fuzzer rule_fuzzer.cpp)
target_link_libraries(rule_fuzzer PRIVATE ice_engine ice_flags)
target_link_options(rule_fuzzer PRIVATE -fsanitize=fuzzer)
