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
        known_.malware.emplace_back(
            "test list", std::vector{ice::platform::hash_file(write(L"abc.txt", "abc"))});
    }

    ice::platform::FileHasher hasher_;
    ice::KnownFiles known_;
};

TEST_F(ScanFile, RecognisesMalwareUnderAnotherName)
{
    const ice::ScanResult result = scan_file(hasher_, write(L"holiday.jpg", "abc"), known_);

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
    known_.malware.emplace_back("a wrong list", std::vector{ice::platform::hash_file(path)});

    const ice::ScanResult result = scan_file(hasher_, path, known_);

    EXPECT_EQ(result.verdict(), Verdict::clean);
    EXPECT_NE(result.dismissed_because().find("part of Windows"), std::string::npos);
    EXPECT_EQ(result.reasons().size(), 1U);
}

// The weakness of a hash scanner, and the reason for stage 2.
TEST_F(ScanFile, MissesMalwareWhenOneByteChanges)
{
    EXPECT_EQ(scan_file(hasher_, write(L"abd.txt", "abd"), known_).verdict(), Verdict::clean);
}

TEST_F(ScanFile, DoesNotCallAnUnreadableFileClean)
{
    const ice::ScanResult result = scan_file(hasher_, in_folder(L"missing.txt"), known_);

    EXPECT_EQ(result.verdict(), Verdict::error);
    ASSERT_EQ(result.reasons().size(), 1U);
}

} // namespace
