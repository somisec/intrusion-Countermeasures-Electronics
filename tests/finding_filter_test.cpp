// SPDX-License-Identifier: GPL-3.0-or-later
#include "finding_filter.h"

#include "finding.h"

#include "ice/platform/file_hash.h"
#include "ice/platform/file_scan.h"
#include "temp_folder.h"

#include <gtest/gtest.h>

#include <stdexcept>
#include <string>

namespace {

using ice::Verdict;
using ice::platform::is_only_a_text;

class FindingFilterTest : public TempFolder {
protected:
    // What a scan says about a file with these contents. Every text has its own hash here.
    static ice::ScanResult result(Verdict verdict, char contents = 'a')
    {
        ice::ScanResult result;
        result.set_sha256({static_cast<std::uint8_t>(contents)});
        if (verdict != Verdict::clean) {
            result.add({verdict, "rule", "looks bad"});
        }
        return result;
    }

    const std::filesystem::path file_ = L"C:\\file.txt";
    ice::platform::TrustedFiles trusted_{in_folder(L"trusted.txt")};
    FindingFilter filter_{trusted_};
};

TEST_F(FindingFilterTest, OnlyLetsFindingsThrough)
{
    EXPECT_FALSE(filter_.is_news(file_, result(Verdict::clean)));
    EXPECT_FALSE(filter_.is_news(file_, result(Verdict::error)));
    EXPECT_TRUE(filter_.is_news(file_, result(Verdict::suspicious)));
    EXPECT_TRUE(filter_.is_news(L"C:\\other.txt", result(Verdict::malicious)));
}

// A log file with something suspicious in it can grow all day.
TEST_F(FindingFilterTest, DoesNotRepeatItself)
{
    EXPECT_TRUE(filter_.is_news(file_, result(Verdict::suspicious, 'a')));
    EXPECT_FALSE(filter_.is_news(file_, result(Verdict::suspicious, 'b')));
    EXPECT_TRUE(filter_.is_news(file_, result(Verdict::malicious, 'c'))) << "that's worse";
    EXPECT_FALSE(filter_.is_news(file_, result(Verdict::malicious, 'c')));
    EXPECT_TRUE(filter_.is_news(file_, result(Verdict::malicious, 'd'))) << "it's another one";
}

TEST_F(FindingFilterTest, ReportsMalwareThatComesBack)
{
    EXPECT_TRUE(filter_.is_news(file_, result(Verdict::malicious)));
    filter_.forget(file_); // it went to quarantine
    EXPECT_TRUE(filter_.is_news(file_, result(Verdict::malicious)));

    EXPECT_FALSE(filter_.is_news(file_, result(Verdict::clean)));
    EXPECT_TRUE(filter_.is_news(file_, result(Verdict::malicious)));
}

// Somebody who writes about hacking saves such a file all the time.
TEST_F(FindingFilterTest, KnowsTextsThatCannotRun)
{
    ice::Reason command{.verdict = Verdict::suspicious,
                        .source = "rule",
                        .detail = "a command",
                        .is_about_scripts = true};
    ice::ScanResult result;
    result.add(command);
    EXPECT_TRUE(is_only_a_text(L"C:\\notes.md", result));
    EXPECT_FALSE(is_only_a_text(L"C:\\run.PS1", result));

    command.file_inside = "folder/notes.md";
    result.add(command);
    EXPECT_TRUE(is_only_a_text(L"C:\\files.zip", result));
    command.file_inside = "folder/run.js";
    result.add(command);
    EXPECT_FALSE(is_only_a_text(L"C:\\files.zip", result));

    EXPECT_FALSE(is_only_a_text(file_, FindingFilterTest::result(Verdict::suspicious)));
}

TEST_F(FindingFilterTest, TellsWhatItHasFound)
{
    const Finding finding = to_finding(file_, result(Verdict::suspicious));
    EXPECT_EQ(finding.verdict, Verdict::suspicious);
    EXPECT_EQ(finding.reason, "looks bad");
    EXPECT_FALSE(finding.is_archive);
    EXPECT_THROW(static_cast<void>(to_finding(file_, result(Verdict::clean))), std::logic_error);
}

// Somebody uses `ice trust` while ICE watches the file.
TEST_F(FindingFilterTest, ReadsTheNewestListOfTrustedFiles)
{
    const std::filesystem::path path = write(L"tool.exe", "tool");
    ice::ScanResult result;
    result.set_sha256(ice::platform::hash_file(path));
    result.add({Verdict::malicious, "hash list", "found on the list"});
    trusted_.add(path);

    EXPECT_FALSE(filter_.is_news(path, result));
}

// Nobody can move such a file to quarantine, because ICE never saw what is in it.
TEST_F(FindingFilterTest, KnowsFilesThatAnotherAntivirusBlocks)
{
    ice::ScanResult blocked;
    blocked.add({Verdict::malicious, "another antivirus", "it blocks this file"});

    EXPECT_TRUE(is_blocked(blocked));
    EXPECT_TRUE(filter_.is_news(file_, blocked));
    EXPECT_FALSE(filter_.is_news(file_, blocked));
    EXPECT_THROW(static_cast<void>(to_finding(file_, blocked)), std::logic_error);

    EXPECT_FALSE(is_blocked(result(Verdict::malicious)));
    EXPECT_FALSE(is_blocked(result(Verdict::clean)));
    ice::ScanResult unreadable;
    unreadable.add({Verdict::error, "file reader", "somebody else uses this file"});
    EXPECT_FALSE(is_blocked(unreadable));
}

TEST_F(FindingFilterTest, SaysMoreIfTheListOfTrustedFilesIsDamaged)
{
    write(L"trusted.txt", "this is no hash");

    EXPECT_TRUE(filter_.is_news(file_, result(Verdict::malicious)));
}

} // namespace
