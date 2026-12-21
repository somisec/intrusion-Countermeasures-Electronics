// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "temp_folder.h"

#include <gtest/gtest.h>

#include <vector>

namespace {

using ice::Verdict;
using ice::platform::scan_file;

class ScanFile : public TempFolder {
protected:
    ScanFile()
    {
        // Pretend that a file with the text "abc" is malware.
        ice::HashList list("test list");
        list.add(ice::platform::hash_file(write(L"abc.txt", "abc")));
        lists_.push_back(list);
    }

    ice::platform::FileHasher hasher_;
    std::vector<ice::HashList> lists_;
};

TEST_F(ScanFile, RecognisesMalwareUnderAnotherName)
{
    const ice::ScanResult result = scan_file(hasher_, write(L"holiday.jpg", "abc"), lists_);

    EXPECT_EQ(result.verdict(), Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_EQ(result.reasons()[0].detail, "found on the list: test list");
}

// The weakness of a hash scanner, and the reason for stage 2.
TEST_F(ScanFile, MissesMalwareWhenOneByteChanges)
{
    EXPECT_EQ(scan_file(hasher_, write(L"abd.txt", "abd"), lists_).verdict(), Verdict::clean);
}

TEST_F(ScanFile, DoesNotCallAnUnreadableFileClean)
{
    const ice::ScanResult result = scan_file(hasher_, in_folder(L"missing.txt"), lists_);

    EXPECT_EQ(result.verdict(), Verdict::error);
    ASSERT_EQ(result.reasons().size(), 1U);
}

} // namespace
