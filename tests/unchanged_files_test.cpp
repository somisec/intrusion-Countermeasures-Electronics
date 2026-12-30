// SPDX-License-Identifier: GPL-3.0-or-later
//
// ICE doesn't read a clean file again if it hasn't changed. These tests try to change one
// without ICE noticing.
#include "ice/checked_files.h"
#include "ice/platform/checked_files_store.h"
#include "ice/platform/clock.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/parallel_scan.h"

#include "small_program.h"
#include "temp_folder.h"
#include "test_zip.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using ice::CheckedFiles;
using ice::ScanResult;
using ice::Verdict;
using ice::platform::FileScanner;

constexpr std::string_view good = "good";
constexpr std::string_view evil = "evil"; // just as long

// Whether Windows can count the changes on the drive of a file. It can't on most USB sticks.
bool drive_can_count_changes(const std::filesystem::path& path)
{
    std::wstring drive(path.native().size() + 1, L'\0');
    DWORD features = 0;
    EXPECT_TRUE(GetVolumePathNameW(path.c_str(), drive.data(), static_cast<DWORD>(drive.size())));
    EXPECT_TRUE(
        GetVolumeInformationW(drive.c_str(), nullptr, 0, nullptr, nullptr, &features, nullptr, 0));
    return (features & FILE_SUPPORTS_USN_JOURNAL) != 0 && !on_wine();
}

class ScanTwice : public TempFolder {
protected:
    // ICE only remembers a file if it hasn't changed for a minute.
    std::filesystem::path write_old(const std::wstring& name, std::string_view content) const
    {
        std::filesystem::path path = write(name, content);
        make_old(path);
        return path;
    }

    // A scan that starts with what the last one has written down.
    ScanResult scan(const std::filesystem::path& path) { return scan(path, knowledge_); }
    ScanResult scan(const std::filesystem::path& path, const ice::Knowledge& knowledge,
                    bool check_all = false)
    {
        CheckedFiles files = remembered();
        if (check_all) {
            files.check_everything_again();
        }
        ScanResult result = FileScanner(knowledge, workers_, &files).scan(path);
        write_down(files);
        return result;
    }

    [[nodiscard]] CheckedFiles remembered() const
    {
        if (memory_.empty()) {
            return CheckedFiles(ice::platform::windows_time());
        }
        std::istringstream input(memory_);
        return CheckedFiles::read(input, {}, ice::platform::windows_time());
    }
    void write_down(CheckedFiles& files)
    {
        memory_.clear();
        files.write(
            [this](std::span<const std::uint8_t> piece) {
                memory_.append(piece.begin(), piece.end());
            },
            {});
    }

    ice::Knowledge knowledge_;
    ice::platform::ScanWorkers workers_{
        worker_with_rules("rule evil { strings: $evil = \"evil\" condition: $evil }")};
    std::shared_ptr<ice::platform::ScanWorker> keep_it_running_ = workers_.shared();
    std::string memory_;
};

class UnchangedFiles : public ScanTwice {
protected:
    void SetUp() override
    {
        if (!drive_can_count_changes(folder())) {
            GTEST_SKIP() << "nobody counts the changes on this drive";
        }
        // If this fails, an administrator has to turn it on. The README explains how.
        ASSERT_TRUE(ice::platform::drive_counts_changes(folder()));
    }
};

// Without a number for every change, ICE can't know whether a file is still the same.
TEST_F(ScanTwice, ReadsEverythingAgainIfTheDriveDoesNotCountChanges)
{
    if (drive_can_count_changes(folder())) {
        GTEST_SKIP() << "Windows counts the changes on this drive";
    }
    EXPECT_FALSE(ice::platform::drive_counts_changes(folder()));
    const std::filesystem::path path = write_old(L"a.txt", good);
    static_cast<void>(scan(path));
    EXPECT_FALSE(scan(path).unchanged());
}

// Opens a file for as long as this object exists.
class Handle {
public:
    Handle(const std::filesystem::path& path, DWORD access, DWORD sharing)
        : handle_(CreateFileW(path.c_str(), access, sharing, nullptr, OPEN_EXISTING, 0, nullptr))
    {
        EXPECT_NE(handle_, INVALID_HANDLE_VALUE);
    }
    ~Handle() { CloseHandle(handle_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;

    void write(std::string_view text) const
    {
        DWORD written = 0;
        EXPECT_TRUE(
            WriteFile(handle_, text.data(), static_cast<DWORD>(text.size()), &written, nullptr));
    }
    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

private:
    HANDLE handle_;
};

constexpr DWORD share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

TEST_F(UnchangedFiles, AreNotReadAgain)
{
    const std::filesystem::path path = write_old(L"a.txt", good);

    const ScanResult first = scan(path);
    EXPECT_EQ(first.verdict(), Verdict::clean);
    EXPECT_FALSE(first.unchanged());

    // This is the proof: nobody can read the file now.
    const Handle locked(path, GENERIC_READ, 0);
    const ScanResult second = scan(path);
    EXPECT_EQ(second.verdict(), Verdict::clean);
    EXPECT_TRUE(second.unchanged());
    EXPECT_FALSE(second.sha256().has_value());

    // With --all, ICE wants to read it.
    EXPECT_EQ(scan(path, knowledge_, true).verdict(), Verdict::error);
}

TEST_F(UnchangedFiles, StayTheSameWhenSomebodyReadsThem)
{
    const std::filesystem::path path = write_old(L"a.txt", good);
    static_cast<void>(scan(path));
    static_cast<void>(ice::platform::hash_file(path));

    EXPECT_TRUE(scan(path).unchanged());
}

// The oldest trick: malware puts back the time that everybody sees. This one puts back all
// four of them, and the file has the same size.
TEST_F(UnchangedFiles, AreNotThoseWithTheirOldTimes)
{
    const std::filesystem::path path = write_old(L"a.txt", good);
    static_cast<void>(scan(path));
    ASSERT_TRUE(scan(path).unchanged());

    const FILE_BASIC_INFO before = times_of(path);
    Handle(path, GENERIC_WRITE, share_all).write(evil);
    set_times(path, before);
    const FILE_BASIC_INFO after = times_of(path);
    ASSERT_EQ(after.LastWriteTime.QuadPart, before.LastWriteTime.QuadPart);
    ASSERT_EQ(after.ChangeTime.QuadPart, before.ChangeTime.QuadPart);
    ASSERT_EQ(after.CreationTime.QuadPart, before.CreationTime.QuadPart);

    EXPECT_EQ(scan(path).verdict(), Verdict::suspicious);
}

TEST_F(UnchangedFiles, AreNotOthersWithTheSameName)
{
    const std::filesystem::path path = write_old(L"a.txt", good);
    static_cast<void>(scan(path));

    const std::filesystem::path other = write_old(L"b.txt", evil);
    ASSERT_TRUE(MoveFileExW(other.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING));

    EXPECT_EQ(scan(path).verdict(), Verdict::suspicious);
}

// A program can keep a file open and change it whenever it wants. Windows doesn't give the
// file a new number every time, so ICE must not remember it.
TEST_F(UnchangedFiles, AreNotThoseThatSomebodyCanWriteTo)
{
    const std::filesystem::path path = write_old(L"a.txt", good);
    {
        const Handle writer(path, GENERIC_READ | GENERIC_WRITE, share_all);
        writer.write(good);
        make_old(path);
        EXPECT_EQ(scan(path).verdict(), Verdict::clean);

        SetFilePointer(writer.get(), 0, nullptr, FILE_BEGIN);
        writer.write(evil);
        make_old(path);
        EXPECT_EQ(scan(path).verdict(), Verdict::suspicious);
    }
    EXPECT_EQ(scan(path).verdict(), Verdict::suspicious);
}

// The same through a memory mapping. That works even when the file itself is closed.
TEST_F(UnchangedFiles, AreNotThoseInTheMemoryOfAnotherProgram)
{
    const std::filesystem::path path = write_old(L"a.txt", good);
    char* view = nullptr;
    {
        const Handle file(path, GENERIC_READ | GENERIC_WRITE, share_all);
        const HANDLE mapping =
            CreateFileMappingW(file.get(), nullptr, PAGE_READWRITE, 0, 0, nullptr);
        ASSERT_NE(mapping, nullptr);
        view = static_cast<char*>(MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0));
        CloseHandle(mapping);
        ASSERT_NE(view, nullptr);
    }
    EXPECT_EQ(scan(path).verdict(), Verdict::clean);
    std::ranges::copy(evil, view);

    const ScanResult result = scan(path);
    UnmapViewOfFile(view);
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
}

// It would most likely change again soon.
TEST_F(UnchangedFiles, AreOnlyThoseThatHaveBeenLeftAloneForAWhile)
{
    const std::filesystem::path path = write(L"a.txt", good);
    static_cast<void>(scan(path));
    EXPECT_FALSE(scan(path).unchanged());

    make_old(path);
    EXPECT_FALSE(scan(path).unchanged());
    EXPECT_TRUE(scan(path).unchanged());
}

// To find out whether somebody writes to a file, ICE has to lock it for a moment. A program
// that writes to a log all the time must not run into that.
TEST_F(UnchangedFiles, DoNotGetInTheWayOfOtherPrograms)
{
    const std::filesystem::path path = write(L"log.txt", good);
    std::atomic<bool> stop = false;
    int scans = 0;
    std::jthread scanner([&] {
        CheckedFiles files(ice::platform::windows_time());
        FileScanner file_scanner(knowledge_, workers_, &files);
        for (; !stop; ++scans) {
            EXPECT_EQ(file_scanner.scan(path).verdict(), Verdict::clean);
        }
    });

    int failures = 0;
    for (int i = 0; i < 20'000; ++i) {
        const HANDLE log = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                       OPEN_EXISTING, 0, nullptr);
        if (log == INVALID_HANDLE_VALUE) {
            ++failures;
            continue;
        }
        DWORD written = 0;
        WriteFile(log, "good", 4, &written, nullptr);
        CloseHandle(log);
    }
    stop = true;
    scanner.join();
    EXPECT_EQ(failures, 0);
    EXPECT_GT(scans, 100);
}

TEST_F(UnchangedFiles, AreReadAgainIfTheyAreOnANewList)
{
    const std::filesystem::path path = write_old(L"a.txt", good);
    static_cast<void>(scan(path));

    ice::Knowledge more;
    more.malware.emplace_back("new list",
                              std::vector{ice::start_of(ice::platform::hash_file(path))});
    EXPECT_EQ(scan(path, more).verdict(), Verdict::malicious);

    // And ICE doesn't remember it as a clean file anymore.
    EXPECT_FALSE(scan(path).unchanged());
}

TEST_F(UnchangedFiles, CanBeArchives)
{
    TestZip archive;
    archive.add_deflated("a.txt", good);
    const std::filesystem::path path = write_old(L"good.zip", archive.build());
    EXPECT_EQ(scan(path).files_inside(), 1U);
    EXPECT_TRUE(scan(path).unchanged());
    EXPECT_TRUE(scan(path).gaps().empty());

    // ICE still has to say that it couldn't look at everything.
    archive.add_with_password("secret.txt");
    const std::filesystem::path with_password = write_old(L"password.zip", archive.build());
    EXPECT_FALSE(scan(with_password).unchanged());
    EXPECT_TRUE(scan(with_password).unchanged());
    EXPECT_EQ(scan(with_password).gaps().size(), 1U);
}

// The user can change the mind about a file, so ICE looks at it again every time. That also goes
// for one in an archive.
TEST_F(UnchangedFiles, AreNotArchivesWithATrustedFile)
{
    TestZip archive;
    archive.add_deflated("a.txt", evil);
    const std::filesystem::path path = write_old(L"a.zip", archive.build());
    const std::filesystem::path inside = write_old(L"a.txt", evil);
    knowledge_.trusted = {"trusted", {ice::start_of(ice::platform::hash_file(inside))}};
    EXPECT_EQ(scan(path).verdict(), Verdict::clean);
    EXPECT_FALSE(scan(path).unchanged());
}

// If ICE remembers a file by mistake, --all finds it. After that, a normal scan has to find
// it as well.
TEST_F(UnchangedFiles, AreForgottenWhenAFullScanFindsSomething)
{
    const std::filesystem::path path = write_old(L"a.txt", evil);
    {
        ice::platform::ScanWorkers without_the_rule(worker_with_rules());
        CheckedFiles files = remembered();
        EXPECT_EQ(FileScanner(knowledge_, without_the_rule, &files).scan(path).verdict(),
                  Verdict::clean);
        write_down(files);
    }
    ASSERT_TRUE(scan(path).unchanged());

    EXPECT_EQ(scan(path, knowledge_, true).verdict(), Verdict::suspicious);
    EXPECT_EQ(scan(path).verdict(), Verdict::suspicious);
}

// Only the hash of a large virtual disk is checked. But a web server also runs PHP code from
// a file that starts like a virtual disk, as long as its name ends in .php.
TEST_F(UnchangedFiles, HaveToBeCheckedAgainUnderAnotherName)
{
    std::string start = "<<< Oracle VM VirtualBox Disk Image >>>\n";
    start.resize(64);
    const std::filesystem::path disk =
        write(L"a.vdi", start + "\x7F\x10\xDA\xBE" + std::string(evil));
    resize(disk, 65 * 1024 * 1024);
    const std::filesystem::path page = in_folder(L"a.php");
    ASSERT_TRUE(CreateHardLinkW(page.c_str(), disk.c_str(), nullptr));
    make_old(disk);

    for (int i = 0; i < 2; ++i) {
        const ScanResult result = scan(disk);
        EXPECT_EQ(result.verdict(), Verdict::clean);
        EXPECT_TRUE(result.rules_left_out());
        EXPECT_EQ(result.unchanged(), i == 1);
    }
    EXPECT_EQ(scan(page).verdict(), Verdict::suspicious);
    EXPECT_EQ(scan(page).verdict(), Verdict::suspicious);
}

// The same goes for a program that is fine as "setup.exe", but not as "holiday.jpg".
TEST_F(UnchangedFiles, HaveToBeCheckedAgainUnderAMisleadingName)
{
    const std::filesystem::path good_name = write(L"setup.exe", small_program());
    const std::filesystem::path bad_name = in_folder(L"holiday.jpg");
    ASSERT_TRUE(CreateHardLinkW(bad_name.c_str(), good_name.c_str(), nullptr));
    make_old(good_name);

    EXPECT_FALSE(scan(good_name).unchanged());
    EXPECT_TRUE(scan(good_name).unchanged());
    EXPECT_EQ(scan(bad_name).verdict(), Verdict::suspicious);
    EXPECT_EQ(scan(bad_name).verdict(), Verdict::suspicious);
}

TEST_F(UnchangedFiles, AreOnlyCleanOnes)
{
    const std::filesystem::path path = write_old(L"a.txt", evil);
    for (int i = 0; i < 2; ++i) {
        const ScanResult result = scan(path);
        EXPECT_EQ(result.verdict(), Verdict::suspicious);
        EXPECT_FALSE(result.unchanged());
    }

    // The same if the user trusts it.
    knowledge_.trusted = ice::HashList("trusted", {ice::start_of(ice::platform::hash_file(path))});
    for (int i = 0; i < 2; ++i) {
        const ScanResult result = scan(path);
        EXPECT_EQ(result.verdict(), Verdict::clean);
        EXPECT_EQ(result.reasons().size(), 1U);
        EXPECT_FALSE(result.unchanged());
    }
}

// With many threads, every file still gets reported once.
TEST_F(UnchangedFiles, AreFoundByAllThreads)
{
    for (int i = 0; i < 300; ++i) {
        write_old(std::to_wstring(i % 7) + L"/" + std::to_wstring(i) + L".txt",
                  i % 100 == 0 ? evil : good);
    }
    const auto count_unchanged = [this] {
        CheckedFiles files = remembered();
        ice::platform::FileWalker walk(folder());
        int unchanged = 0;
        int suspicious = 0;
        ice::platform::scan_files(
            walk, knowledge_, workers_, 8,
            [&](const ice::platform::FoundFile&, const ScanResult& result) {
                unchanged += result.unchanged() ? 1 : 0;
                suspicious += result.verdict() == Verdict::suspicious ? 1 : 0;
            },
            &files);
        write_down(files);
        EXPECT_EQ(suspicious, 3);
        return unchanged;
    };

    EXPECT_EQ(count_unchanged(), 0);
    EXPECT_EQ(count_unchanged(), 297);
}

} // namespace
