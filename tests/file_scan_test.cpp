// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "ice/rule_parser.h"
#include "temp_folder.h"

#include <gtest/gtest.h>

#include <vector>

namespace {

using ice::Verdict;
using ice::platform::FileScanner;

class ScanFile : public TempFolder {
protected:
    ScanFile()
    {
        // Pretend that a file with the text "abc" is malware.
        knowledge_.malware.emplace_back(
            "test list", std::vector{ice::platform::hash_file(write(L"abc.txt", "abc"))});
    }

    [[nodiscard]] ice::ScanResult scan(const std::filesystem::path& path) const
    {
        return FileScanner(knowledge_).scan(path);
    }

    ice::Knowledge knowledge_;
};

TEST_F(ScanFile, RecognisesMalwareUnderAnotherName)
{
    const ice::ScanResult result = scan(write(L"holiday.jpg", "abc"));

    EXPECT_EQ(result.verdict(), Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_EQ(result.reasons()[0].detail, "found on the list: test list");
}

// Attackers use files from Windows too, so those end up on lists of malware.
TEST_F(ScanFile, DismissesAGenuineWindowsFile)
{
    if (GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "wine_get_version") != nullptr) {
        GTEST_SKIP() << "only real Windows has signed system files";
    }
    std::array<wchar_t, MAX_PATH> system{};
    ASSERT_NE(GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size())), 0U);
    const std::filesystem::path path = std::wstring(system.data()) + L"\\cryptext.dll";
    knowledge_.malware.emplace_back("a wrong list", std::vector{ice::platform::hash_file(path)});

    const ice::ScanResult result = scan(path);

    EXPECT_EQ(result.verdict(), Verdict::clean);
    EXPECT_NE(result.dismissed_because().find("part of Windows"), std::string::npos);
    EXPECT_EQ(result.reasons().size(), 1U);
}

// The weakness of a hash scanner, and the reason for stage 2.
TEST_F(ScanFile, MissesMalwareWhenOneByteChanges)
{
    EXPECT_EQ(scan(write(L"abd.txt", "abd")).verdict(), Verdict::clean);
}

TEST_F(ScanFile, DoesNotCallAnUnreadableFileClean)
{
    const ice::ScanResult result = scan(in_folder(L"missing.txt"));

    EXPECT_EQ(result.verdict(), Verdict::error);
    ASSERT_EQ(result.reasons().size(), 1U);
}

// Both look at the same contents, because the file is only read once.
TEST_F(ScanFile, UsesListsAndRules)
{
    knowledge_.rules = ice::RuleSet(ice::parse_rules(
        "rule starts_with_a { strings: $a = \"a\" condition: $a at 0 }", "test.yar"));

    const ice::ScanResult both = scan(in_folder(L"abc.txt"));
    EXPECT_EQ(both.verdict(), Verdict::malicious);
    EXPECT_EQ(both.reasons().size(), 2U);

    const ice::ScanResult rule = scan(write(L"other.txt", "another file"));
    EXPECT_EQ(rule.verdict(), Verdict::suspicious);
    ASSERT_EQ(rule.reasons().size(), 1U);
    EXPECT_EQ(rule.reasons()[0].detail, "starts_with_a");
}

// ICE reads files in blocks of 1 MiB. A string can start in one block and end in
// the next one.
TEST_F(ScanFile, FindsAStringBetweenTwoBlocks)
{
    knowledge_.rules = ice::RuleSet(ice::parse_rules(
        "rule marker { strings: $m = \"find me\" condition: #m == 1 }", "test.yar"));

    for (std::size_t before = 1024 * 1024 - 8; before <= 1024 * 1024 + 1; ++before) {
        const std::string text = std::string(before, '.') + "find me" + std::string(100, '.');
        EXPECT_EQ(scan(write(L"large.bin", text)).verdict(), Verdict::suspicious) << before;
    }
    EXPECT_EQ(scan(write(L"large.bin", std::string(1024 * 1024 + 50, '.'))).verdict(),
              Verdict::clean);
}

TEST_F(ScanFile, StartsAgainForEveryFile)
{
    knowledge_.rules = ice::RuleSet(ice::parse_rules(
        "rule both { strings: $a = \"one\" $b = \"two\" condition: $a and $b }", "test.yar"));
    FileScanner scanner(knowledge_);

    EXPECT_EQ(scanner.scan(write(L"1.txt", "one")).verdict(), Verdict::clean);
    EXPECT_EQ(scanner.scan(in_folder(L"missing.txt")).verdict(), Verdict::error);
    EXPECT_EQ(scanner.scan(write(L"2.txt", "two")).verdict(), Verdict::clean);
    EXPECT_EQ(scanner.scan(write(L"3.txt", "one two")).verdict(), Verdict::suspicious);
}

} // namespace
