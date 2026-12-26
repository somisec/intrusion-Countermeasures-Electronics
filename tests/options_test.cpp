// SPDX-License-Identifier: GPL-3.0-or-later
#include "arguments.h"
#include "watch_options.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace {

using Words = std::vector<std::wstring>;

WatchOptions read(const Words& words)
{
    WatchOptions options;
    Arguments arguments(words);
    while (!arguments.empty()) {
        EXPECT_TRUE(read_watch_option(arguments.next(), arguments, options));
    }
    return options;
}

TEST(Arguments, ReadPathsThatPowerShellChanged)
{
    EXPECT_EQ(to_path(L"C:\\My files\""), L"C:\\My files");
    EXPECT_THROW(static_cast<void>(to_path(L"C:\\My files\" --hashes list.txt")), WrongUsage);
}

TEST(Arguments, OnlyAcceptWholeNumbers)
{
    EXPECT_EQ(to_number(L"12"), 12U);
    for (const std::wstring word : {L"", L"-1", L"1.5", L"12 ", L"many"}) {
        EXPECT_EQ(to_number(word), std::nullopt);
    }
}

// ICE saves the options, and the program in the background reads them again.
TEST(WatchOptions, AreTheSameAfterTheyWereSaved)
{
    const Words words = to_words(read(
        {L"C:\\Users\\me", L"D:\\", L"--hashes", L"C:\\list.txt", L"--rules", L"C:\\a.yar",
         L"--rules", L"C:\\b.yar", L"--no-builtin-rules", L"--no-sandbox", L"--engine", L"ice"}));
    const WatchOptions options = read(words);

    EXPECT_EQ(options.folders, (std::vector<std::filesystem::path>{L"C:\\Users\\me", L"D:\\"}));
    EXPECT_EQ(options.knowledge.hash_files, std::vector<std::filesystem::path>{L"C:\\list.txt"});
    EXPECT_EQ(options.knowledge.rule_files,
              (std::vector<std::filesystem::path>{L"C:\\a.yar", L"C:\\b.yar"}));
    EXPECT_FALSE(options.knowledge.builtin_rules);
    EXPECT_FALSE(options.knowledge.sandbox);
    EXPECT_EQ(options.knowledge.engine, ice::Engine::ice);
    EXPECT_EQ(to_words(options), words);
}

// Windows starts the program in another folder, so "list.txt" would mean another file.
TEST(WatchOptions, SaveCompletePaths)
{
    const WatchOptions options = read(to_words(read({L"folder", L"--hashes", L"list.txt"})));

    EXPECT_EQ(options.folders[0], std::filesystem::current_path() / L"folder");
    EXPECT_EQ(options.knowledge.hash_files[0], std::filesystem::current_path() / L"list.txt");
}

TEST(WatchOptions, StandForTheFoldersOfTheUserIfThereAreNone)
{
    const std::vector<std::filesystem::path> folders = folders_to_watch(read({}));

    ASSERT_FALSE(folders.empty());
    EXPECT_TRUE(std::filesystem::is_directory(folders[0]));
    EXPECT_EQ(folders_to_watch(read({L"C:\\one"})), std::vector<std::filesystem::path>{L"C:\\one"});
}

// Nobody should have to ask for the sandbox.
TEST(WatchOptions, UseTheSandbox)
{
    EXPECT_TRUE(read({}).knowledge.sandbox);
    EXPECT_TRUE(read(to_words(read({L"C:\\one"}))).knowledge.sandbox);
}

TEST(WatchOptions, DoNotAcceptOthers)
{
    WatchOptions options;
    Arguments arguments({L"--hashes"});

    EXPECT_FALSE(read_watch_option(L"--threads", arguments, options));
    EXPECT_THROW(static_cast<void>(read_watch_option(arguments.next(), arguments, options)),
                 WrongUsage);
}

} // namespace
