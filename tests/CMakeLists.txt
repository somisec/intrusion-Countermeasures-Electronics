find_package(GTest CONFIG REQUIRED)
include(GoogleTest)

add_executable(engine_tests
    sha256_test.cpp
    verdict_test.cpp
)
target_link_libraries(engine_tests PRIVATE ice_engine ice_flags GTest::gtest_main)
gtest_discover_tests(engine_tests DISCOVERY_TIMEOUT 60)

if(WIN32)
    add_executable(platform_tests
        file_hash_test.cpp
        text_test.cpp
    )
    target_link_libraries(platform_tests PRIVATE ice_platform ice_flags GTest::gtest_main)
    gtest_discover_tests(platform_tests DISCOVERY_TIMEOUT 60)

    # Run the real program and check what it prints.
    add_test(NAME ice.prints_the_hash
        COMMAND ice hash "${CMAKE_CURRENT_SOURCE_DIR}/data/abc.txt")
    set_tests_properties(ice.prints_the_hash PROPERTIES PASS_REGULAR_EXPRESSION
        "^ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\r?\n$")

    add_test(NAME ice.explains_a_missing_file COMMAND ice hash no-such-file.txt)
    set_tests_properties(ice.explains_a_missing_file PROPERTIES PASS_REGULAR_EXPRESSION
        "ice: can't open no-such-file.txt: .+ \\(error 2\\)")

    add_test(NAME ice.fails_on_a_missing_file COMMAND ice hash no-such-file.txt)
    set_tests_properties(ice.fails_on_a_missing_file PROPERTIES WILL_FAIL TRUE)
endif()
