// SPDX-License-Identifier: GPL-3.0-or-later
#include "archive_text.h"
#include "finding.h"
#include "wording.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using ice::Verdict;
using State = ice::FileInside::State;

ice::ScanResult result_with_a_finding(Verdict verdict)
{
    ice::ScanResult result;
    result.set_sha256({1});
    result.add({verdict, "score", "113 points", {"+113: something"}, "inner.zip > tool.exe"});
    return result;
}

TEST(ArchiveText, SaysWhereTheFindingIs)
{
    ice::ScanResult result = result_with_a_finding(Verdict::suspicious);
    result.add_gap("1 file in it needs a password");
    EXPECT_EQ(describe(L"C:\\a.zip", result), "suspicious: C:\\a.zip\n"
                                              "    in inner.zip > tool.exe: score: 113 points\n"
                                              "        +113: something\n"
                                              "    1 file in it needs a password");
}

// ICE couldn't look at everything, so it must not call the archive clean.
TEST(ArchiveText, DoesNotCallAnArchiveCleanIfSomethingIsMissing)
{
    ice::ScanResult result;
    EXPECT_EQ(describe(L"C:\\a.zip", result), "clean: C:\\a.zip");
    result.add_gap("1 file in it needs a password");
    EXPECT_EQ(describe(L"C:\\a.zip", result), "incomplete: C:\\a.zip\n"
                                              "    1 file in it needs a password");
}

// Whoever makes the archive chooses the names.
TEST(ArchiveText, ShowsStrangeNamesSafely)
{
    EXPECT_EQ(name_inside("folder/r\xC3\xA4kning.txt"), "folder/r\xC3\xA4kning.txt");
    EXPECT_EQ(name_inside("photo_\xE2\x80\xAEgpj.exe"), "photo_\xEF\xBF\xBDgpj.exe");
    const std::string name = name_inside(std::string(60'000, 'x') + "/end.exe");
    EXPECT_LT(name.size(), 250U);
    EXPECT_TRUE(name.starts_with("[...]xxx"));
    EXPECT_TRUE(name.ends_with("xxx/end.exe"));
}

TEST(ArchiveText, WarnsThatTheWholeArchiveMoves)
{
    const Finding inside = to_finding(L"C:\\a.zip", result_with_a_finding(Verdict::malicious));
    EXPECT_EQ(inside.reason, "in inner.zip > tool.exe: 113 points");
    EXPECT_TRUE(inside.is_archive);

    ice::ScanResult result;
    result.set_sha256({1});
    result.add({Verdict::malicious, "hash list", "found on a list"});
    const Finding whole_file = to_finding(L"C:\\a.zip", result);
    EXPECT_EQ(whole_file.reason, "found on a list");
    EXPECT_FALSE(whole_file.is_archive);

    EXPECT_EQ(warning_about_archives({whole_file}), "");
    EXPECT_NE(warning_about_archives({whole_file, inside}).find("moves the whole archive"),
              std::string::npos);
}

TEST(ArchiveText, ListsTheFiles)
{
    const std::vector<ice::platform::FileDetails::Inside> files{
        {"tool.exe", true, State::complete, ice::FileType::windows_program, 1'500'000},
        {"secret.txt", true, State::needs_password, ice::FileType::unknown, 5},
        {"old.txt", false, State::damaged, ice::FileType::unknown, 1},
    };
    EXPECT_EQ(describe_archive(files, 3),
              "Inside, there are 3 files:\n\n"
              "          Size  Type                                Name\n"
              "        1.5 MB  Windows program                     tool.exe\n"
              "       5 bytes  needs a password                    secret.txt\n"
              "        1 byte  unknown                             old.txt (damaged) (hidden: it "
              "isn't on the list of files)");
    EXPECT_TRUE(describe_archive(files, 1003).ends_with("\n\nAnd 1,000 more files."));
}

} // namespace
