find_package(GTest CONFIG REQUIRED)
find_package(Threads REQUIRED)
include(GoogleTest)

# While building, every test program starts once to list its tests. The normal
# limit of 5 seconds is too short on a slow PC, or when Defender checks a new file.
set(time_to_list_tests DISCOVERY_TIMEOUT 60)

add_executable(engine_tests
    bounded_queue_test.cpp
    builtin_rules_test.cpp
    hash_list_test.cpp
    knowledge_test.cpp
    pattern_search_test.cpp
    quarantine_record_test.cpp
    rule_test.cpp
    sha256_test.cpp
    verdict_test.cpp
)
target_link_libraries(engine_tests PRIVATE
    ice_engine ice_rules ice_flags GTest::gtest_main Threads::Threads)
target_compile_definitions(engine_tests PRIVATE ICE_RULES_FOLDER="${CMAKE_SOURCE_DIR}/rules")
gtest_discover_tests(engine_tests ${time_to_list_tests})

if(WIN32)
    add_executable(platform_tests
        file_hash_test.cpp
        file_scan_test.cpp
        file_walk_test.cpp
        parallel_scan_test.cpp
        paths_test.cpp
        quarantine_test.cpp
        signature_test.cpp
        temp_folder.h
        text_test.cpp
        trusted_files_test.cpp
    )
    target_link_libraries(platform_tests PRIVATE ice_platform ice_flags GTest::gtest_main)
    gtest_discover_tests(platform_tests ${time_to_list_tests})

    # Run the real program and check what it prints.
    set(data "${CMAKE_CURRENT_SOURCE_DIR}/data")

    add_test(NAME ice.prints_the_hash COMMAND ice hash "${data}/abc.txt")
    set_tests_properties(ice.prints_the_hash PROPERTIES PASS_REGULAR_EXPRESSION
        "^ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\r?\n$")

    add_test(NAME ice.explains_a_missing_file COMMAND ice hash no-such-file.txt)
    set_tests_properties(ice.explains_a_missing_file PROPERTIES PASS_REGULAR_EXPRESSION
        "ice: can't open .+no-such-file.txt: .+ \\(error 2\\)")

    add_test(NAME ice.fails_on_a_missing_file COMMAND ice hash no-such-file.txt)
    set_tests_properties(ice.fails_on_a_missing_file PROPERTIES WILL_FAIL TRUE)

    add_test(NAME ice.scan_finds_a_file_on_the_list
        COMMAND ice scan "${data}" --hashes "${data}/abc-hash-list.txt")
    set_tests_properties(ice.scan_finds_a_file_on_the_list PROPERTIES PASS_REGULAR_EXPRESSION
        "Loaded 1 hash .+malicious: .+abc.txt.+found on the list: abc-hash-list.txt.+Found 1 malicious file")

    # A failed download can leave a file without hashes. Finding nothing with such
    # a list would look like good news.
    add_test(NAME ice.scan_refuses_a_list_without_hashes
        COMMAND ice scan "${data}" --hashes "${data}/empty-hash-list.txt")
    set_tests_properties(ice.scan_refuses_a_list_without_hashes PROPERTIES PASS_REGULAR_EXPRESSION
        "ice: empty-hash-list.txt has no hashes in it")

    set(rules "${CMAKE_CURRENT_SOURCE_DIR}/rules")
    add_test(NAME ice.scan_uses_more_rules
        COMMAND ice scan "${rules}" --rules "${rules}/greeting.yar")
    set_tests_properties(ice.scan_uses_more_rules PROPERTIES PASS_REGULAR_EXPRESSION
        "Loaded 1 rule from greeting.yar.+suspicious: .+greeting.txt.+rule: A friendly greeting .greeting.+Found 1 suspicious file\\.")

    add_test(NAME ice.scan_explains_a_mistake_in_a_rule
        COMMAND ice scan "${rules}" --rules "${rules}/broken.yar")
    set_tests_properties(ice.scan_explains_a_mistake_in_a_rule PROPERTIES PASS_REGULAR_EXPRESSION
        "ice: broken.yar, line 4: the quote at the end of this text is missing")

    # This one stops before it changes the list of trusted files on this PC.
    add_test(NAME ice.trust_refuses_a_folder COMMAND ice trust "${data}")
    set_tests_properties(ice.trust_refuses_a_folder PROPERTIES PASS_REGULAR_EXPRESSION
        "is a folder. ICE only trusts single files")

    add_test(NAME ice.scan_uses_the_given_number_of_threads COMMAND ice scan "${data}" --threads 3)
    set_tests_properties(ice.scan_uses_the_given_number_of_threads PROPERTIES
        PASS_REGULAR_EXPRESSION "Checked 3 files .+ with 3 threads")

    add_test(NAME ice.scan_finds_nothing_without_a_list COMMAND ice scan "${data}")
    set_tests_properties(ice.scan_finds_nothing_without_a_list PROPERTIES PASS_REGULAR_EXPRESSION
        "Checked 3 files .+Found no known malware")
endif()
