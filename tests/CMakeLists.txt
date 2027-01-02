find_package(GTest CONFIG REQUIRED)
find_package(Threads REQUIRED)
include(GoogleTest)

# While building, every test program starts once to list its tests. The normal
# limit of 5 seconds is too short on a slow PC, or when Defender checks a new file.
set(time_to_list_tests DISCOVERY_TIMEOUT 60)

add_executable(engine_tests
    archive_findings_test.cpp
    archive_reader_test.cpp
    bounded_queue_test.cpp
    builtin_rules_test.cpp
    changed_files_test.cpp
    checked_files_test.cpp
    command_line_test.cpp
    command_tricks_test.cpp
    entropy_test.cpp
    file_type_test.cpp
    hash_list_test.cpp
    inflate_test.cpp
    knowledge_test.cpp
    memory_budget_test.cpp
    misleading_name_test.cpp
    old_methods_test.cpp
    packed_data.h
    pattern_search_test.cpp
    program_news_test.cpp
    program_properties_test.cpp
    program_reader_test.cpp
    quarantine_record_test.cpp
    rule_test.cpp
    rules_to_test.h
    running_programs_test.cpp
    scan_messages_test.cpp
    score_test.cpp
    script_rules_test.cpp
    script_text_test.cpp
    shortcut_reader_test.cpp
    sha256_test.cpp
    signs_test.cpp
    started_program_test.cpp
    test_program.h
    test_report.h
    test_windows_report.h
    test_zip.h
    unpacked_contents_test.cpp
    verdict_test.cpp
    windows_reports_test.cpp
    zip_reader_test.cpp
)
target_link_libraries(engine_tests PRIVATE
    ice_model ice_rules ice_flags GTest::gtest_main Threads::Threads)
target_compile_definitions(engine_tests PRIVATE ICE_SOURCE_FOLDER="${CMAKE_SOURCE_DIR}")
if(ICE_YARA_X)
    target_sources(engine_tests PRIVATE
        engine_comparison_test.cpp family_rules_test.cpp yara_x_rules_test.cpp)
endif()
gtest_discover_tests(engine_tests ${time_to_list_tests})

# For compare-with-pefile.py, compare-with-zipfile.py and compare-shortcuts.ps1.
add_executable(program_dump program_dump.cpp)
target_link_libraries(program_dump PRIVATE ice_model ice_flags)
add_executable(shortcut_dump shortcut_dump.cpp)
target_link_libraries(shortcut_dump PRIVATE ice_parsers ice_flags)
add_executable(zip_dump zip_dump.cpp)
target_link_libraries(zip_dump PRIVATE ice_parsers ice_flags)

set(models "${CMAKE_CURRENT_SOURCE_DIR}/models")
add_model(small_model "${models}/good.txt")
add_executable(model_tests learned_model_test.cpp)
target_link_libraries(model_tests PRIVATE
    small_model ice_flags GTest::gtest_main Threads::Threads)
gtest_discover_tests(model_tests ${time_to_list_tests})

# The build checks the learned model, so ICE can rely on it later. Each of these files has
# one mistake.
set(built_in "${CMAKE_CURRENT_BINARY_DIR}/model.cpp")
add_test(NAME embed_model.builds_a_model_in COMMAND embed_model "${built_in}" "${models}/good.txt")
foreach(mistake IN ITEMS
        "endless-limit|line 3: the limits for code_entropy make no sense"
        "half-a-tree|line 7: this tree isn't complete"
        "no-extra-trees|there have to be trees of both kinds"
        "no-limit|there have to be trees of both kinds, and a limit above 0"
        "no-limits|line 3: the limits for code_entropy make no sense"
        "no-number|line 3: \"seven\" isn't a number"
        "no-such-limit|line 7: \"0.2:0\" asks for too much"
        "no-such-property|line 7: \"4.0:60\" asks for too much"
        "same-limit|line 3: the limits for code_entropy make no sense"
        "same-name|line 6: the name \"Sleep\" doesn't fit in here"
        "too-large|line 7: \"40000\" isn't a number that fits in here"
        "too-many-leaves|line 7: \"=250\" is too much"
        "too-many-limits|line 3: the limits for code_entropy make no sense"
        "too-many-properties|line 258: there are too many properties"
        "unknown-number|line 4: ICE has no number called \"selections\""
        "wrong-order|line 3: the limits for code_entropy make no sense")
    string(REPLACE "|" ";" mistake "${mistake}")
    list(GET mistake 0 file)
    list(GET mistake 1 message)
    set(test "embed_model.explains_${file}")
    add_test(NAME ${test} COMMAND embed_model "${built_in}" "${models}/${file}.txt")
    set_tests_properties(${test} PROPERTIES PASS_REGULAR_EXPRESSION "${message}")
endforeach()

if(WIN32)
    # The tests need a worker that breaks when they tell it to.
    add_executable(test_worker test_worker.cpp)
    target_link_libraries(test_worker PRIVATE ice_scan_service ice_flags advapi32 user32 ws2_32)

    # And a program that they can start and end.
    add_executable(test_program test_program.cpp)
    target_link_libraries(test_program PRIVATE ice_flags)

    add_executable(platform_tests
        archive_scan_test.cpp
        broken_worker_test.cpp
        checked_files_store_test.cpp
        file_finder_test.cpp
        file_hash_test.cpp
        file_scan_test.cpp
        file_walk_test.cpp
        live_scan_test.cpp
        parallel_scan_test.cpp
        paths_test.cpp
        program_reporter_test.cpp
        program_watch_test.cpp
        quarantine_test.cpp
        sandbox_test.cpp
        script_service_test.cpp
        signature_test.cpp
        small_program.h
        startup_test.cpp
        temp_folder.h
        test_program.h
        test_shortcut.h
        test_zip.h
        text_test.cpp
        trusted_files_test.cpp
        unchanged_files_test.cpp
        windows_loader_test.cpp
        worker_settings.h
    )
    target_link_libraries(platform_tests PRIVATE
        ice_model ice_platform ice_flags GTest::gtest_main userenv ws2_32)
    # Most of the library is for its own use, and some of that needs tests as well.
    target_include_directories(platform_tests PRIVATE "${CMAKE_SOURCE_DIR}/platform/src")
    target_compile_definitions(platform_tests PRIVATE
        ICE_AMSI=L"$<TARGET_FILE:ice-amsi>"
        ICE_TEST_PROGRAM=L"$<TARGET_FILE:test_program>"
        ICE_WORKER=L"$<TARGET_FILE:ice-worker>" ICE_TEST_WORKER=L"$<TARGET_FILE:test_worker>")
    add_dependencies(platform_tests ice-amsi ice-worker test_program test_worker)
    gtest_discover_tests(platform_tests ${time_to_list_tests})

    add_executable(app_tests
        archive_text_test.cpp
        finding_filter_test.cpp
        findings_file_test.cpp
        notice_test.cpp
        options_test.cpp
        program_finding_test.cpp
        program_text_test.cpp
        script_finding_test.cpp
        startup_text_test.cpp
        temp_folder.h
    )
    target_link_libraries(app_tests PRIVATE ice_app ice_flags GTest::gtest_main)
    gtest_discover_tests(app_tests ${time_to_list_tests})

    # Run the real program and check what it prints.
    set(data "${CMAKE_CURRENT_SOURCE_DIR}/data")
    option(ICE_TESTS_WITHOUT_SANDBOX "Start ICE without its sandbox. Wine on Linux has none" OFF)
    set(scan ice scan)
    if(ICE_TESTS_WITHOUT_SANDBOX)
        list(APPEND scan --no-sandbox)
    endif()

    add_test(NAME ice.prints_the_hash COMMAND ice hash "${data}/abc.txt")
    set_tests_properties(ice.prints_the_hash PROPERTIES PASS_REGULAR_EXPRESSION
        "^ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\r?\n$")

    # On the PC of somebody who works on ICE, it can be on.
    add_test(NAME ice.says_whether_it_checks_scripts COMMAND ice scripts)
    set_tests_properties(ice.says_whether_it_checks_scripts PROPERTIES
        PASS_REGULAR_EXPRESSION "^(ICE doesn't check scripts|Windows asks ICE)")

    add_test(NAME ice.scripts_explains_what_it_knows COMMAND ice scripts maybe)
    set_tests_properties(ice.scripts_explains_what_it_knows PROPERTIES
        PASS_REGULAR_EXPRESSION "scripts only knows on and off")

    add_test(NAME ice.says_whether_it_checks_programs COMMAND ice programs)
    set_tests_properties(ice.says_whether_it_checks_programs PROPERTIES
        PASS_REGULAR_EXPRESSION "^ICE (doesn't check programs|checks every program)")

    add_test(NAME ice.programs_explains_what_it_knows COMMAND ice programs maybe)
    set_tests_properties(ice.programs_explains_what_it_knows PROPERTIES
        PASS_REGULAR_EXPRESSION "programs only knows on and off")

    add_test(NAME ice.says_what_a_file_is COMMAND ice type "$<TARGET_FILE:ice>")
    set_tests_properties(ice.says_what_a_file_is PROPERTIES
        PASS_REGULAR_EXPRESSION "^Windows program\r?\n$")

    add_test(NAME ice.does_not_guess_what_a_file_is COMMAND ice type "${data}/abc.txt")
    set_tests_properties(ice.does_not_guess_what_a_file_is PROPERTIES
        PASS_REGULAR_EXPRESSION "^unknown\\. Many files have nothing at their start")

    add_test(NAME ice.explains_a_missing_file COMMAND ice hash no-such-file.txt)
    set_tests_properties(ice.explains_a_missing_file PROPERTIES PASS_REGULAR_EXPRESSION
        "ice: can't open .+no-such-file.txt: .+ \\(error 2\\)")

    add_test(NAME ice.fails_on_a_missing_file COMMAND ice hash no-such-file.txt)
    set_tests_properties(ice.fails_on_a_missing_file PROPERTIES WILL_FAIL TRUE)

    add_test(NAME ice.scan_finds_a_file_on_the_list
        COMMAND ${scan} "${data}" --hashes "${data}/abc-hash-list.txt")
    set_tests_properties(ice.scan_finds_a_file_on_the_list PROPERTIES PASS_REGULAR_EXPRESSION
        "Loaded 1 hash .+malicious: .+abc.txt.+found on the list: abc-hash-list.txt.+Found 1 malicious file")

    # A failed download can leave a file without hashes. Finding nothing with such
    # a list would look like good news.
    add_test(NAME ice.scan_refuses_a_list_without_hashes
        COMMAND ${scan} "${data}" --hashes "${data}/empty-hash-list.txt")
    set_tests_properties(ice.scan_refuses_a_list_without_hashes PROPERTIES PASS_REGULAR_EXPRESSION
        "ice: empty-hash-list.txt has no hashes in it")

    set(rules "${CMAKE_CURRENT_SOURCE_DIR}/rules")
    add_test(NAME ice.scan_uses_more_rules
        COMMAND ${scan} "${rules}" --rules "${rules}/greeting.yar")
    set_tests_properties(ice.scan_uses_more_rules PROPERTIES PASS_REGULAR_EXPRESSION
        "Loaded 1 rule from greeting.yar.+suspicious: .+greeting.txt.+rule: A friendly greeting .greeting.+Found 1 suspicious file\\.")

    # Write-ups about hacking have the same commands in them as an attack, but they can't run.
    set(texts "${CMAKE_CURRENT_SOURCE_DIR}/texts")
    add_test(NAME ice.scan_puts_texts_into_one_line
        COMMAND ${scan} "${texts}" --all --rules "${texts}/command.yar")
    set_tests_properties(ice.scan_puts_texts_into_one_line PROPERTIES
        PASS_REGULAR_EXPRESSION
        "suspicious: .+script.cmd.+Found 1 suspicious file\\..+Found commands from attacks in 1 text, .+Add --show-texts"
        FAIL_REGULAR_EXPRESSION "suspicious: .+notes.md")
    add_test(NAME ice.scan_shows_texts
        COMMAND ${scan} "${texts}" --all --rules "${texts}/command.yar" --show-texts)
    set_tests_properties(ice.scan_shows_texts PROPERTIES
        PASS_REGULAR_EXPRESSION "suspicious: .+notes.md.+Found commands from attacks in 1 text, ")
    add_test(NAME ice.scan_shows_a_text_if_somebody_asks_about_it
        COMMAND ${scan} "${texts}/notes.md" --rules "${texts}/command.yar")
    set_tests_properties(ice.scan_shows_a_text_if_somebody_asks_about_it PROPERTIES
        PASS_REGULAR_EXPRESSION "suspicious: .+notes.md")

    add_test(NAME ice.scan_explains_a_mistake_in_a_rule
        COMMAND ${scan} "${rules}" --rules "${rules}/broken.yar" --engine ice)
    set_tests_properties(ice.scan_explains_a_mistake_in_a_rule PROPERTIES PASS_REGULAR_EXPRESSION
        "ice: broken.yar, line 4: the quote at the end of this text is missing")

    # YARA-X has its own explanation, and even shows the place. A version without it
    # has to say so, and not use the other engine without a word.
    add_test(NAME ice.scan_uses_yara_x_if_it_is_there
        COMMAND ${scan} "${rules}" --rules "${rules}/broken.yar" --engine yara-x)
    if(ICE_YARA_X)
        set(expected "ice: YARA-X can't use the rules in broken.yar:.+broken.yar:4:")
    else()
        set(expected "ice: this version of ICE was built without YARA-X")
    endif()
    set_tests_properties(ice.scan_uses_yara_x_if_it_is_there PROPERTIES
        PASS_REGULAR_EXPRESSION "${expected}")

    add_test(NAME ice.scan_warns_without_the_sandbox COMMAND ice scan "${data}" --no-sandbox)
    set_tests_properties(ice.scan_warns_without_the_sandbox PROPERTIES PASS_REGULAR_EXPRESSION
        "Careful: without the sandbox, a file that attacks ICE can do everything .+Checked")

    set(inspect ice inspect --no-builtin-rules)
    if(ICE_TESTS_WITHOUT_SANDBOX)
        list(APPEND inspect --no-sandbox)
    endif()
    add_test(NAME ice.inspect_shows_what_is_in_a_program COMMAND ${inspect} "$<TARGET_FILE:ice>")
    set_tests_properties(ice.inspect_shows_what_is_in_a_program PROPERTIES PASS_REGULAR_EXPRESSION
        "clean: .+type: Windows program.+program for the terminal.+\\.text .+read, run.+KERNEL32")

    add_test(NAME ice.inspect_shows_the_names_of_functions
        COMMAND ${inspect} "$<TARGET_FILE:ice>" --functions)
    set_tests_properties(ice.inspect_shows_the_names_of_functions PROPERTIES
        PASS_REGULAR_EXPRESSION "KERNEL32.+ CreateFileW")

    # Malware often hides its code with encryption, so other antivirus programs don't trust data
    # that looks random. The rules in the worker shouldn't look like that.
    add_test(NAME ice.has_no_data_that_looks_encrypted
        COMMAND ${inspect} "$<TARGET_FILE:ice-worker>")
    set_tests_properties(ice.has_no_data_that_looks_encrypted PROPERTIES PASS_REGULAR_EXPRESSION
        "clean: .+\\.rdata +[0-9.]+ [KM]B +[0-9.]+ [KM]B +[0-6]\\.[0-9]+ ")

    add_test(NAME ice.inspect_explains_that_a_text_is_no_program
        COMMAND ${inspect} "${data}/abc.txt")
    set_tests_properties(ice.inspect_explains_that_a_text_is_no_program PROPERTIES
        PASS_REGULAR_EXPRESSION "type: unknown.+only look inside Windows programs")

    add_test(NAME ice-worker.explains_what_it_is_for COMMAND ice-worker)
    set_tests_properties(ice-worker.explains_what_it_is_for PROPERTIES PASS_REGULAR_EXPRESSION
        "^ICE starts this program when it needs it\\. To scan something, use ice\\.exe\\.")

    # This one stops before it changes the list of trusted files on this PC.
    add_test(NAME ice.trust_refuses_a_folder COMMAND ice trust "${data}")
    set_tests_properties(ice.trust_refuses_a_folder PROPERTIES PASS_REGULAR_EXPRESSION
        "is a folder. ICE only trusts single files")

    # These two stop before anything runs in the background. watch-in-background.ps1 tests
    # the rest.
    add_test(NAME ice.start_explains_an_option_that_does_not_exist COMMAND ice start --quarantine)
    set_tests_properties(ice.start_explains_an_option_that_does_not_exist PROPERTIES
        PASS_REGULAR_EXPRESSION "ice: there is no option --quarantine")

    add_test(NAME ice.watch_explains_a_missing_folder COMMAND ice watch "${data}/no-such-folder")
    set_tests_properties(ice.watch_explains_a_missing_folder PROPERTIES PASS_REGULAR_EXPRESSION
        "ice: there is no folder .+no-such-folder")

    # ICE remembers clean files, so the second run wouldn't read them without --all.
    add_test(NAME ice.scan_uses_the_given_number_of_threads
        COMMAND ${scan} "${data}" --all --threads 3)
    set_tests_properties(ice.scan_uses_the_given_number_of_threads PROPERTIES
        PASS_REGULAR_EXPRESSION "Checked 3 files .+ with 3 threads")

    add_test(NAME ice.scan_shows_every_file COMMAND ${scan} "${data}" --all --show-all)
    set_tests_properties(ice.scan_shows_every_file PROPERTIES
        PASS_REGULAR_EXPRESSION "clean: .+abc\\.txt.+Checked 3 files")

    add_test(NAME ice.scan_finds_nothing_without_a_list COMMAND ${scan} "${data}" --all)
    set_tests_properties(ice.scan_finds_nothing_without_a_list PROPERTIES PASS_REGULAR_EXPRESSION
        "Checked 3 files .+Found no known malware")
endif()
