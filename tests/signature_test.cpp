// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/signature.h"

#include "ice/platform/file_hash.h"
#include "temp_folder.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <array>
#include <filesystem>
#include <fstream>
#include <ios>
#include <string>

namespace {

using ice::platform::hash_file;
using ice::platform::is_part_of_windows;

std::filesystem::path windows_folder()
{
    std::array<wchar_t, MAX_PATH> folder{};
    const UINT length = GetSystemWindowsDirectoryW(folder.data(), static_cast<UINT>(folder.size()));
    return std::wstring(folder.data(), length);
}

bool is_there(const std::filesystem::path& path)
{
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

class Signature : public TempFolder {
protected:
    void SetUp() override
    {
        // Wine, which runs these tests on Linux, has its own files without signatures.
        if (GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "wine_get_version") != nullptr) {
            GTEST_SKIP() << "only real Windows has signed system files";
        }
    }

    static bool check(const std::filesystem::path& path)
    {
        return is_part_of_windows(path, hash_file(path));
    }
};

// The second one was on a real malware list by mistake.
TEST_F(Signature, RecognisesFilesFromWindowsCatalogs)
{
    EXPECT_TRUE(check(windows_folder() / "System32" / "cmd.exe"));
    EXPECT_TRUE(check(windows_folder() / "System32" / "cryptext.dll"));
}

TEST_F(Signature, RecognisesFilesWithTheSignatureInside)
{
    EXPECT_TRUE(check(windows_folder() / "explorer.exe"));
    EXPECT_TRUE(check(windows_folder() / "System32" / "ntoskrnl.exe"));
}

TEST_F(Signature, DoesNotCareAboutTheNameOrThePlace)
{
    const std::filesystem::path copy = in_folder(L"holiday.jpg");
    ASSERT_TRUE(CopyFileW((windows_folder() / "System32" / "cmd.exe").c_str(), copy.c_str(), TRUE));

    EXPECT_TRUE(check(copy));
}

// --- Attacks ---

TEST_F(Signature, NoticesAChangedByte)
{
    const std::filesystem::path copy = in_folder(L"cmd.exe");
    ASSERT_TRUE(CopyFileW((windows_folder() / "System32" / "cmd.exe").c_str(), copy.c_str(), TRUE));
    {
        std::fstream file(copy, std::ios::in | std::ios::out | std::ios::binary);
        file.seekg(5000);
        const int byte = file.get();
        file.seekp(5000);
        file.put(static_cast<char>(byte ^ 1));
        ASSERT_TRUE(file.good());
    }

    EXPECT_FALSE(check(copy));
}

TEST_F(Signature, IsNotImpressedByAName)
{
    EXPECT_FALSE(check(write(L"Windows/System32/cmd.exe", "malware")));
}

// These programs have a valid signature, but they aren't part of Windows. Not
// even PowerShell 7, which comes from Microsoft. If a list reports one of them,
// the user has to hear about it.
TEST_F(Signature, DoesNotAcceptOtherSignedPrograms)
{
    const std::filesystem::path programs = windows_folder().root_path() / "Program Files";
    int checked = 0;
    for (const char* const program : {"PowerShell/7/pwsh.exe", "Git/cmd/git.exe"}) {
        const std::filesystem::path path = (programs / program).make_preferred();
        if (is_there(path)) {
            ++checked;
            EXPECT_FALSE(check(path)) << path;
        }
    }
    if (checked == 0) {
        GTEST_SKIP() << "this PC doesn't have these programs";
    }
}

// Somebody could swap the file between the scan and this check.
TEST_F(Signature, ChecksTheContentsFromTheScan)
{
    const ice::Sha256Digest scanned = hash_file(write(L"malware.exe", "malware"));

    EXPECT_FALSE(is_part_of_windows(windows_folder() / "System32" / "cmd.exe", scanned));
    EXPECT_FALSE(is_part_of_windows(in_folder(L"missing.exe"), scanned));
}

} // namespace
