// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "ice/platform/file_hash.h"
#include "ice/platform/windows_error.h"

#include "temp_folder.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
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
            "test list",
            std::vector{ice::start_of(ice::platform::hash_file(write(L"abc.txt", "abc")))});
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
    if (on_wine()) {
        GTEST_SKIP() << "only real Windows has signed system files";
    }
    std::array<wchar_t, MAX_PATH> system{};
    ASSERT_NE(GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size())), 0U);
    const std::filesystem::path path = std::wstring(system.data()) + L"\\cryptext.dll";
    knowledge_.malware.emplace_back("a wrong list",
                                    std::vector{ice::start_of(ice::platform::hash_file(path))});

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

// With Defender on the same PC, Windows refuses to open the files that Defender knows.
// That's the best reason of all to report them.
TEST(ResultWithoutContents, IsMaliciousIfAnotherAntivirusBlocksTheFile)
{
    for (const auto code : {static_cast<std::uint32_t>(ERROR_VIRUS_INFECTED),
                            static_cast<std::uint32_t>(ERROR_VIRUS_DELETED)}) {
        const ice::ScanResult result =
            ice::platform::result_without_contents({"can't open shell.php", code});

        EXPECT_EQ(result.verdict(), Verdict::malicious);
        EXPECT_FALSE(result.sha256().has_value());
        ASSERT_EQ(result.reasons().size(), 1U);
        EXPECT_EQ(result.reasons()[0].source, "another antivirus");
    }

    const ice::ScanResult in_use =
        ice::platform::result_without_contents({"can't open log.txt", ERROR_SHARING_VIOLATION});
    EXPECT_EQ(in_use.verdict(), Verdict::error);
    EXPECT_TRUE(in_use.reasons()[0].detail.starts_with("can't open log.txt: "));
}

TEST_F(ScanFile, GivesUpOnAFileThatIsTooLarge)
{
    const std::filesystem::path path = write(L"ten.txt", "0123456789");

    EXPECT_EQ(FileScanner(knowledge_).scan(path, 10).verdict(), Verdict::clean);
    const ice::ScanResult result = FileScanner(knowledge_).scan(path, 9);
    EXPECT_EQ(result.verdict(), Verdict::error);
    EXPECT_FALSE(result.sha256().has_value());
}

// Both look at the same contents, because the file is only read once.
TEST_F(ScanFile, UsesListsAndRules)
{
    knowledge_.rules = ice::load_rules(
        {{"test.yar", "rule starts_with_a { strings: $a = \"a\" condition: $a at 0 }"}});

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
    knowledge_.rules = ice::load_rules(
        {{"test.yar", "rule marker { strings: $m = \"find me\" condition: #m == 1 }"}});

    for (std::size_t before = 1024 * 1024 - 8; before <= 1024 * 1024 + 1; ++before) {
        const std::string text = std::string(before, '.') + "find me" + std::string(100, '.');
        EXPECT_EQ(scan(write(L"large.bin", text)).verdict(), Verdict::suspicious) << before;
    }
    EXPECT_EQ(scan(write(L"large.bin", std::string(1024 * 1024 + 50, '.'))).verdict(),
              Verdict::clean);
}

// An engine that never gets through a file.
class SlowEngine : public ice::RuleEngine {
public:
    [[nodiscard]] const std::vector<ice::RuleInfo>& rules() const noexcept override
    {
        return rules_;
    }
    [[nodiscard]] std::unique_ptr<ice::RuleScan> new_scan() const override
    {
        return std::make_unique<Scan>();
    }

private:
    class Scan : public ice::RuleScan {
    public:
        void start(std::uint64_t) override {}
        void add(std::span<const std::uint8_t>) override {}
        [[nodiscard]] std::vector<ice::RuleInfo> finish() override
        {
            throw std::runtime_error("the rules took too long");
        }
    };
    std::vector<ice::RuleInfo> rules_;
};

TEST_F(ScanFile, DoesNotCallAFileCleanWithoutTheRules)
{
    knowledge_.rules = std::make_unique<SlowEngine>();

    const ice::ScanResult unknown = scan(write(L"unknown.txt", "unknown"));
    EXPECT_EQ(unknown.verdict(), Verdict::error);
    ASSERT_EQ(unknown.reasons().size(), 1U);
    EXPECT_NE(unknown.reasons()[0].detail.find("unknown.txt: the rules took too long"),
              std::string::npos);

    // The list of malware still counts.
    EXPECT_EQ(scan(in_folder(L"abc.txt")).verdict(), Verdict::malicious);
}

TEST_F(ScanFile, StartsAgainForEveryFile)
{
    knowledge_.rules = ice::load_rules(
        {{"test.yar", "rule both { strings: $a = \"one\" $b = \"two\" condition: $a and $b }"}});
    FileScanner scanner(knowledge_);

    EXPECT_EQ(scanner.scan(write(L"1.txt", "one")).verdict(), Verdict::clean);
    EXPECT_EQ(scanner.scan(in_folder(L"missing.txt")).verdict(), Verdict::error);
    EXPECT_EQ(scanner.scan(write(L"2.txt", "two")).verdict(), Verdict::clean);
    EXPECT_EQ(scanner.scan(write(L"3.txt", "one two")).verdict(), Verdict::suspicious);
}

} // namespace
