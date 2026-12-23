// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/quarantine.h"

#include "ice/platform/file_hash.h"
#include "temp_folder.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <array>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

using ice::platform::hash_file;
using ice::platform::Quarantine;

// Wine, which runs these tests on Linux, does a few things differently.
bool on_wine()
{
    return GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "wine_get_version") != nullptr;
}

bool is_there(const std::filesystem::path& path)
{
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::string contents_of(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

// Makes `link` a second way into `folder`. Any user may do that.
bool make_junction(const std::filesystem::path& link, const std::filesystem::path& folder)
{
    // mklink doesn't know \\?\, so leave out those four characters.
    const std::wstring command = L"mklink /J \"" + link.wstring().substr(4) + L"\" \"" +
                                 folder.wstring().substr(4) + L"\" >nul 2>&1";
    static_cast<void>(_wsystem(command.c_str()));
    const DWORD attributes = GetFileAttributesW(link.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

class QuarantineTest : public TempFolder {
protected:
    // Puts a file in quarantine the way a scan does it.
    unsigned add(const std::filesystem::path& path)
    {
        return quarantine_.add(path, hash_file(path), "found on the list: test list");
    }

    // The reason why `action` was refused, or an empty text if it wasn't.
    template <typename Action> static std::string complaint_about(const Action& action)
    {
        try {
            action();
            return "";
        } catch (const std::runtime_error& error) {
            return error.what();
        }
    }

    Quarantine quarantine_{in_folder(L"ICE/Quarantine")};
};

bool has(const std::string& text, std::string_view part)
{
    return text.find(part) != std::string::npos;
}

TEST_F(QuarantineTest, MovesAFileInAndPutsItBackExactly)
{
    std::string content = "MZ pretend program ";
    for (int i = 0; i < 400'000; ++i) { // more than two blocks of 1 MiB
        content += std::to_string(i % 1000 * 7919);
    }
    ASSERT_GT(content.size(), 2U * 1024 * 1024);
    const std::filesystem::path path = write(L"r\u00E4ksm\u00F6rg\u00E5s.exe", content);

    const unsigned number = add(path);
    EXPECT_FALSE(is_there(path));
    const std::string stored = contents_of(in_folder(L"ICE/Quarantine/1.quarantine"));
    EXPECT_GT(stored.size(), content.size());
    EXPECT_FALSE(has(stored, "pretend program"));

    const auto files = quarantine_.list();
    ASSERT_EQ(files.size(), 1U);
    EXPECT_EQ(files[0].number, number);
    EXPECT_EQ(files[0].problem, "");
    EXPECT_EQ(files[0].record.reason, "found on the list: test list");
    EXPECT_EQ(files[0].record.size, content.size());

    EXPECT_EQ(quarantine_.restore(number), path);
    EXPECT_TRUE(contents_of(path) == content);
    EXPECT_TRUE(quarantine_.list().empty());
}

TEST_F(QuarantineTest, KeepsTimesAndAttributes)
{
    const std::filesystem::path path = write(L"old.txt", "abc");
    const auto old_time = std::filesystem::last_write_time(path) - std::chrono::hours(24 * 365);
    std::filesystem::last_write_time(path, old_time);
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_HIDDEN);
    const DWORD old_attributes = GetFileAttributesW(path.c_str());
    ASSERT_NE(old_attributes & FILE_ATTRIBUTE_HIDDEN, 0U);

    quarantine_.restore(add(path));

    EXPECT_EQ(std::filesystem::last_write_time(path), old_time);
    // A USB stick marks everything as new with the "archive" attribute.
    EXPECT_EQ(GetFileAttributesW(path.c_str()) | FILE_ATTRIBUTE_ARCHIVE,
              old_attributes | FILE_ATTRIBUTE_ARCHIVE);
}

TEST_F(QuarantineTest, TakesAReadOnlyFile)
{
    const std::filesystem::path path = write(L"locked.txt", "abc");
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_READONLY);

    const unsigned number = add(path);
    EXPECT_FALSE(is_there(path));

    quarantine_.restore(number);
    EXPECT_NE(GetFileAttributesW(path.c_str()) & FILE_ATTRIBUTE_READONLY, 0U);
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL); // so the test can clean up
}

TEST_F(QuarantineTest, TakesAnEmptyFile)
{
    const std::filesystem::path path = write(L"empty.txt", "");

    quarantine_.restore(add(path));

    EXPECT_TRUE(is_there(path));
    EXPECT_EQ(contents_of(path), "");
}

// Windows warns before it opens a downloaded file. That must not get lost.
TEST_F(QuarantineTest, KeepsTheNoteThatAFileWasDownloaded)
{
    const std::filesystem::path path = write(L"download.exe", "abc");
    const std::filesystem::path note = path.wstring() + L":Zone.Identifier";
    const std::string text = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/\r\n";
    std::ofstream(note, std::ios::binary) << text;
    if (contents_of(note) != text) {
        GTEST_SKIP() << "this disk can't store notes";
    }

    const unsigned number = add(path);
    EXPECT_FALSE(is_there(path));
    quarantine_.restore(number);

    EXPECT_EQ(contents_of(path), "abc");
    EXPECT_EQ(contents_of(note), text);
}

// --- Attacks and accidents ---

TEST_F(QuarantineTest, LeavesAFileAloneThatChangedAfterTheScan)
{
    const std::filesystem::path path = write(L"file.txt", "malware");
    const ice::Sha256Digest scanned = hash_file(path);
    write(L"file.txt", "important work");

    const std::string complaint =
        complaint_about([&] { quarantine_.add(path, scanned, "test list"); });

    EXPECT_TRUE(has(complaint, "changed since the scan")) << complaint;
    EXPECT_EQ(contents_of(path), "important work");
    EXPECT_TRUE(quarantine_.list().empty());
}

// After the scan, the folder with the malware is swapped for a link to another
// folder. The path stays the same, but now it leads to somebody else's file.
TEST_F(QuarantineTest, IsNotFooledByASwappedFolder)
{
    const std::filesystem::path precious = write(L"precious/file.txt", "important work");
    const std::filesystem::path path = write(L"trap/file.txt", "malware");
    const ice::Sha256Digest scanned = hash_file(path);
    DeleteFileW(path.c_str());
    RemoveDirectoryW(in_folder(L"trap").c_str());
    if (!make_junction(in_folder(L"trap"), in_folder(L"precious"))) {
        GTEST_SKIP() << "this system can't make junctions";
    }
    ASSERT_EQ(contents_of(path), "important work");

    const std::string complaint =
        complaint_about([&] { quarantine_.add(path, scanned, "test list"); });

    EXPECT_TRUE(has(complaint, "changed since the scan")) << complaint;
    EXPECT_EQ(contents_of(precious), "important work");
    EXPECT_TRUE(quarantine_.list().empty());
    RemoveDirectoryW(in_folder(L"trap").c_str());
}

TEST_F(QuarantineTest, LeavesAFileAloneThatIsInUse)
{
    const std::filesystem::path path = write(L"busy.txt", "abc");
    const ice::Sha256Digest scanned = hash_file(path);
    const HANDLE other_program = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                             FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    ASSERT_NE(other_program, INVALID_HANDLE_VALUE);

    const std::string complaint =
        complaint_about([&] { quarantine_.add(path, scanned, "test list"); });
    CloseHandle(other_program);

    EXPECT_TRUE(has(complaint, "is in use")) << complaint;
    EXPECT_EQ(contents_of(path), "abc");
    EXPECT_TRUE(quarantine_.list().empty());
}

TEST_F(QuarantineTest, LeavesARunningProgramAlone)
{
    if (on_wine()) {
        GTEST_SKIP() << "Wine lets running programs be deleted";
    }
    std::array<wchar_t, MAX_PATH> system{};
    ASSERT_NE(GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size())), 0U);
    const std::filesystem::path path = in_folder(L"running.exe");
    ASSERT_TRUE(
        CopyFileW((std::wstring(system.data()) + L"\\ping.exe").c_str(), path.c_str(), TRUE));

    // ping takes about a minute this way.
    std::wstring command = L"running.exe -n 60 127.0.0.1";
    STARTUPINFOW start{};
    start.cb = sizeof(start);
    PROCESS_INFORMATION process{};
    ASSERT_TRUE(CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE,
                               CREATE_NO_WINDOW, nullptr, nullptr, &start, &process));

    const std::string complaint = complaint_about([&] { add(path); });
    TerminateProcess(process.hProcess, 0);
    WaitForSingleObject(process.hProcess, INFINITE);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    EXPECT_TRUE(has(complaint, "running")) << complaint;
    EXPECT_TRUE(is_there(path));
    EXPECT_TRUE(quarantine_.list().empty());
}

TEST_F(QuarantineTest, LeavesTheWindowsFolderAlone)
{
    std::array<wchar_t, MAX_PATH> windows{};
    ASSERT_NE(GetSystemWindowsDirectoryW(windows.data(), static_cast<UINT>(windows.size())), 0U);
    // Every user may make files in this one.
    const std::filesystem::path path = std::wstring(windows.data()) + L"\\Temp\\ice-test-" +
                                       std::to_wstring(GetCurrentProcessId()) + L".txt";
    std::ofstream(path) << "abc";
    ASSERT_TRUE(is_there(path));

    const std::string complaint = complaint_about([&] { add(path); });

    EXPECT_TRUE(has(complaint, "part of the Windows folder")) << complaint;
    EXPECT_TRUE(is_there(path));
    DeleteFileW(path.c_str());
}

TEST_F(QuarantineTest, NeverOverwritesWhenItPutsAFileBack)
{
    const std::filesystem::path path = write(L"file.txt", "malware");
    const unsigned number = add(path);
    write(L"file.txt", "a new file with the same name");

    const std::string complaint = complaint_about([&] { quarantine_.restore(number); });

    EXPECT_TRUE(has(complaint, "already is a file")) << complaint;
    EXPECT_EQ(contents_of(path), "a new file with the same name");
    EXPECT_EQ(quarantine_.list().size(), 1U);
}

TEST_F(QuarantineTest, KeepsTheFileWhenItsFolderIsGone)
{
    const std::filesystem::path path = write(L"folder/file.txt", "malware");
    const unsigned number = add(path);
    ASSERT_TRUE(RemoveDirectoryW(in_folder(L"folder").c_str()));

    const std::string complaint = complaint_about([&] { quarantine_.restore(number); });
    EXPECT_TRUE(has(complaint, "is gone")) << complaint;
    EXPECT_EQ(quarantine_.list().size(), 1U);

    CreateDirectoryW(in_folder(L"folder").c_str(), nullptr);
    quarantine_.restore(number);
    EXPECT_EQ(contents_of(path), "malware");
}

TEST_F(QuarantineTest, NoticesADamagedCopy)
{
    const std::filesystem::path path = write(L"file.txt", "malware");
    const unsigned number = add(path);
    const std::filesystem::path stored = in_folder(L"ICE/Quarantine/1.quarantine");
    std::string bytes = contents_of(stored);
    bytes.back() = static_cast<char>(bytes.back() ^ 1); // one bit in the contents
    std::ofstream(stored, std::ios::binary) << bytes;

    const std::string complaint = complaint_about([&] { quarantine_.restore(number); });

    EXPECT_TRUE(has(complaint, "is damaged")) << complaint;
    EXPECT_FALSE(is_there(path));
    EXPECT_TRUE(is_there(stored));
}

TEST_F(QuarantineTest, StillListsTheRestWhenOneFileIsBroken)
{
    add(write(L"a.txt", "malware a"));
    add(write(L"b.txt", "malware b"));
    const std::filesystem::path stored = in_folder(L"ICE/Quarantine/1.quarantine");
    const std::string bytes = contents_of(stored);
    std::ofstream(stored, std::ios::binary) << bytes.substr(0, bytes.size() - 3);
    write(L"ICE/Quarantine/7.quarantine", "MZ not from ICE");
    write(L"ICE/Quarantine/notes.txt", "somebody's notes");

    const auto files = quarantine_.list();

    ASSERT_EQ(files.size(), 3U);
    EXPECT_TRUE(has(files[0].problem, "missing")) << files[0].problem;
    EXPECT_EQ(files[1].problem, "");
    EXPECT_TRUE(has(files[2].problem, "not an ICE quarantine file")) << files[2].problem;
    EXPECT_EQ(add(write(L"c.txt", "malware c")), 8U); // never an existing number
}

TEST_F(QuarantineTest, ExplainsAWrongNumber)
{
    EXPECT_TRUE(quarantine_.list().empty());
    EXPECT_EQ(complaint_about([&] { quarantine_.restore(3); }),
              "there is no number 3 in quarantine");
}

} // namespace
