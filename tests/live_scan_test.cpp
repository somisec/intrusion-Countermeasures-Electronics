// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/live_scan.h"

#include "ice/platform/file_hash.h"
#include "ice/platform/file_walk.h"
#include "ice/platform/text.h"
#include "temp_folder.h"
#include "test_zip.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using ice::Verdict;
using ice::platform::LiveScan;
using namespace std::chrono_literals;

// ICE watches one folder, and there can be others next to it.
class LiveScanTest : public TempFolder {
protected:
    LiveScanTest()
    {
        // Pretend that a file with the text "bad" is malware.
        knowledge_.malware.emplace_back(
            "test list",
            std::vector{ice::start_of(ice::platform::hash_file(write(L"watched/old.txt", "bad")))});

        // The real settings would make every test wait for seconds.
        settings_.files.quiet_time = 100ms;
        settings_.files.first_pause = 200ms;
        settings_.collect_for = 10ms;
        settings_.shortest_pause = 100ms;
        settings_.pause_per_search_time = 1;
    }

    void start(std::vector<std::filesystem::path> folders = {})
    {
        if (folders.empty()) {
            folders.push_back(in_folder(L"watched"));
        }
        workers_.emplace(worker_);
        live_.emplace(
            folders, knowledge_, *workers_,
            [this](const std::filesystem::path& path, const ice::ScanResult& result) {
                const std::scoped_lock lock(mutex_);
                verdicts_[path.wstring()] = result.verdict();
                new_result_.notify_all();
            },
            [this](const std::string& problem) {
                problems_.push_back(problem);
                EXPECT_TRUE(problems_expected_) << problem;
            },
            settings_);
    }

    // Waits until ICE says this about a file. Gives false if that takes far too long.
    [[nodiscard]] testing::AssertionResult reports(const std::wstring& name, Verdict verdict)
    {
        const std::wstring path = in_folder(name).wstring();
        std::unique_lock lock(mutex_);
        if (new_result_.wait_for(lock, 30s, [&] {
                const auto entry = verdicts_.find(path);
                return entry != verdicts_.end() && entry->second == verdict;
            })) {
            return testing::AssertionSuccess();
        }
        testing::AssertionResult failure = testing::AssertionFailure();
        failure << "ICE only reported these files:";
        for (const auto& [reported, its_verdict] : verdicts_) {
            failure << "\n"
                    << ice::platform::to_display(reported) << ": " << to_string(its_verdict);
        }
        return failure;
    }

    [[nodiscard]] bool was_scanned(const std::wstring& name)
    {
        const std::scoped_lock lock(mutex_);
        return verdicts_.contains(in_folder(name).wstring());
    }

    ice::Knowledge knowledge_;
    ice::platform::WorkerSettings worker_ = worker_with_rules();
    std::optional<ice::platform::ScanWorkers> workers_;
    LiveScan::Settings settings_;
    std::mutex mutex_;
    std::condition_variable new_result_;
    std::map<std::wstring, Verdict> verdicts_;
    std::vector<std::string> problems_;
    bool problems_expected_ = false;
    std::optional<LiveScan> live_;
};

TEST_F(LiveScanTest, ScansNewFilesAndLeavesTheOldOnesAlone)
{
    const std::wstring far_down =
        L"watched/" + std::wstring(200, L'x') + L"/" + std::wstring(200, L'y') + L"/deep.txt";
    start();
    write(L"watched/new.txt", "bad");
    write(L"watched/hidden.", "bad"); // Windows programs normally can't open this name
    write(far_down, "bad");
    write(L"watched/one/two/harmless.txt", "good");

    EXPECT_TRUE(reports(L"watched/new.txt", Verdict::malicious));
    EXPECT_TRUE(reports(L"watched/hidden.", Verdict::malicious));
    EXPECT_TRUE(reports(far_down, Verdict::malicious));
    EXPECT_TRUE(reports(L"watched/one/two/harmless.txt", Verdict::clean));
    EXPECT_FALSE(was_scanned(L"watched/old.txt"));
}

TEST_F(LiveScanTest, WatchesTheFoldersInsideOfAFolder)
{
    if (on_wine()) {
        GTEST_SKIP() << "Wine only knows folders that somebody made later";
    }
    write(L"watched/one/two/old.txt", "good");
    start();
    write(L"watched/one/two/new.txt", "bad");

    EXPECT_TRUE(reports(L"watched/one/two/new.txt", Verdict::malicious));
}

TEST_F(LiveScanTest, ScansAFileAgainWhenItChanges)
{
    write(L"watched/a.txt", "good");
    start();

    write(L"watched/a.txt", "good as well");
    EXPECT_TRUE(reports(L"watched/a.txt", Verdict::clean));
    write(L"watched/a.txt", "bad");
    EXPECT_TRUE(reports(L"watched/a.txt", Verdict::malicious));
}

// Browsers download a file under another name first.
TEST_F(LiveScanTest, ScansAFileThatGetsANewName)
{
    write(L"elsewhere/b.part", "bad");
    write(L"watched/a.part", "bad");
    start();
    MoveFileW(in_folder(L"watched/a.part").c_str(), in_folder(L"watched/a.exe").c_str());
    MoveFileW(in_folder(L"elsewhere/b.part").c_str(), in_folder(L"watched/b.exe").c_str());

    EXPECT_TRUE(reports(L"watched/a.exe", Verdict::malicious));
    EXPECT_TRUE(reports(L"watched/b.exe", Verdict::malicious));
}

// Windows only reports the folder itself, and not the files that came with it.
TEST_F(LiveScanTest, LooksIntoAFolderThatWasMovedHere)
{
    write(L"elsewhere/box/a.txt", "bad");
    write(L"elsewhere/box/one/two/b.txt", "bad");
    start();
    MoveFileW(in_folder(L"elsewhere/box").c_str(), in_folder(L"watched/box").c_str());

    EXPECT_TRUE(reports(L"watched/box/a.txt", Verdict::malicious));
    EXPECT_TRUE(reports(L"watched/box/one/two/b.txt", Verdict::malicious));
}

// Malware could make thousands of files at once to hide the one that matters.
TEST_F(LiveScanTest, FindsFilesEvenIfWindowsLosesTheChanges)
{
    settings_.buffer_size = 32; // too small for even a single one of these names
    write(L"elsewhere/box/one/a-file-with-a-long-name.txt", "bad");
    // USB sticks don't know when a folder was moved.
    const bool knows_all_changes = times_of(in_folder(L"watched/old.txt")).ChangeTime.QuadPart != 0;
    bool can_change_times = make_old(in_folder(L"watched/old.txt"));
    for (const std::wstring name : {L"box/one/a-file-with-a-long-name.txt", L"box/one", L"box"}) {
        can_change_times = make_old(in_folder(L"elsewhere/" + name)) && can_change_times;
    }
    start();
    write(L"watched/a-new-file-with-a-long-name.txt", "bad");
    MoveFileW(in_folder(L"elsewhere/box").c_str(),
              in_folder(L"watched/a-folder-with-a-long-name").c_str());

    EXPECT_TRUE(reports(L"watched/a-new-file-with-a-long-name.txt", Verdict::malicious));
    if (knows_all_changes) {
        EXPECT_TRUE(reports(L"watched/a-folder-with-a-long-name/one/a-file-with-a-long-name.txt",
                            Verdict::malicious));
    }
    if (can_change_times) { // Wine can't
        EXPECT_FALSE(was_scanned(L"watched/old.txt"));
    }
}

TEST_F(LiveScanTest, DoesNotMissAnyOfManyFiles)
{
    settings_.files.most_memory = 100'000; // enough for about 200 files
    start();
    for (int i = 0; i < 500; ++i) {
        write(L"watched/" + std::to_wstring(i % 10) + L"/" + std::to_wstring(i) + L".txt", "bad");
    }

    for (int i = 0; i < 500; ++i) {
        const std::wstring name = std::to_wstring(i % 10) + L"/" + std::to_wstring(i) + L".txt";
        ASSERT_TRUE(reports(L"watched/" + name, Verdict::malicious)) << i;
    }
}

// Files and folders come, change, move and go in a random order. At the end, ICE has to
// know the truth about every file that is still there.
class LiveScanMess : public LiveScanTest, public testing::WithParamInterface<std::size_t> {};

TEST_P(LiveScanMess, DoesNotConfuseIce)
{
    if (GetParam() < 1024 && times_of(in_folder(L"watched/old.txt")).ChangeTime.QuadPart == 0) {
        GTEST_SKIP() << "a USB stick doesn't know when somebody moved a file";
    }
    settings_.buffer_size = GetParam();
    settings_.files.longest_pause = 1s; // the same few files change all the time here
    CreateDirectoryW(in_folder(L"elsewhere").c_str(), nullptr);
    start();
    std::mt19937 random(1); // a fixed start, so every run does the same
    const auto any_folder = [&random](std::wstring path) {
        while (random() % 3 != 0) {
            path += L"/folder" + std::to_wstring(random() % 4);
        }
        return path;
    };
    for (int i = 0; i < 3000; ++i) {
        const std::wstring folder = any_folder(L"watched");
        const std::wstring file = folder + L"/" + std::to_wstring(random() % 10) + L".txt";
        const std::wstring other = any_folder(random() % 4 == 0 ? L"elsewhere" : L"watched");
        switch (random() % 8) {
        case 0:
            MoveFileW(in_folder(file).c_str(), in_folder(other + L"/moved.txt").c_str());
            break;
        case 1:
            MoveFileW(in_folder(folder).c_str(), in_folder(other + L"/box").c_str());
            break;
        case 2:
            MoveFileW(in_folder(other).c_str(), in_folder(folder + L"/box").c_str());
            break;
        case 3:
            DeleteFileW(in_folder(file).c_str());
            break;
        default:
            write(file, random() % 2 == 0 ? "bad" : "good");
        }
    }

    ice::platform::FileWalker files(in_folder(L"watched"));
    int count = 0;
    while (const auto file = files.next()) {
        if (file->path.filename() != L"old.txt") {
            const std::wstring name = file->path.wstring().substr(folder().wstring().size() + 1);
            const Verdict verdict = file->size == 3 ? Verdict::malicious : Verdict::clean;
            ASSERT_TRUE(reports(name, verdict)) << ice::platform::to_display(file->path);
            ++count;
        }
    }
    EXPECT_GT(count, 20);
}

// With the small buffers, Windows loses changes all the time.
INSTANTIATE_TEST_SUITE_P(Buffer, LiveScanMess, testing::Values(32, 512, 64 * 1024));

TEST_F(LiveScanTest, TriesAgainWhenAFileIsInUse)
{
    start();
    const std::filesystem::path path = in_folder(L"watched/a.txt");
    const HANDLE file =
        CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, 0, nullptr);
    ASSERT_NE(file, INVALID_HANDLE_VALUE);
    DWORD written = 0;
    WriteFile(file, "bad", 3, &written, nullptr);
    Sleep(500);
    EXPECT_FALSE(was_scanned(L"watched/a.txt"));
    CloseHandle(file);

    EXPECT_TRUE(reports(L"watched/a.txt", Verdict::malicious));
}

// Old programs still use names such as AFILEW~1.TXT.
TEST_F(LiveScanTest, ShowsTheRealNameOfAFile)
{
    const std::filesystem::path path = write(L"watched/a file with a long name.txt", "good");
    std::wstring short_path(path.native().size() + 1, L'\0');
    short_path.resize(
        GetShortPathNameW(path.c_str(), short_path.data(), static_cast<DWORD>(short_path.size())));
    if (short_path.find(L'~') == std::wstring::npos) {
        GTEST_SKIP() << "this drive has no short names";
    }
    start();
    std::ofstream(std::filesystem::path(short_path)) << "bad";

    EXPECT_TRUE(reports(L"watched/a file with a long name.txt", Verdict::malicious));
}

// Everything over ten bytes is a large file in these tests, and every step takes a while.
class LiveScanOfLargeFiles : public LiveScanTest {
protected:
    LiveScanOfLargeFiles() : started_(CreateEventW(nullptr, TRUE, FALSE, event_.c_str()))
    {
        settings_.large_file = 10;
        worker_ = obedient_worker();
        worker_.rule_files = {{"slow", ice::platform::to_utf8(event_)}};
        worker_.sandbox = false; // from in there, it couldn't tell anybody when it starts
        CreateDirectoryW(in_folder(L"elsewhere").c_str(), nullptr);
    }
    ~LiveScanOfLargeFiles() override { CloseHandle(started_); }

    // Makes a file that needs many steps, and waits until ICE has started with it.
    void start_with_huge_file(const std::wstring& name, std::uintmax_t megabytes)
    {
        const std::filesystem::path path = write(L"elsewhere/huge", "");
        resize(path, megabytes * 1024 * 1024);
        MoveFileW(path.c_str(), in_folder(name).c_str());
        ASSERT_EQ(WaitForSingleObject(started_, 10'000), WAIT_OBJECT_0);
    }

    void append(const std::wstring& name, std::string_view text) const
    {
        std::ofstream(in_folder(name), std::ios::binary | std::ios::app) << text;
    }

private:
    std::wstring event_ = L"Local\\ICE test " + std::to_wstring(GetCurrentProcessId());
    HANDLE started_; // with a huge file
};

// Nobody has to wait until ICE is done with a huge file.
TEST_F(LiveScanOfLargeFiles, DoesNotForgetTheSmallOnes)
{
    start();
    start_with_huge_file(L"watched/huge.bin", 200);
    for (int i = 0; i < 5; ++i) {
        const std::wstring name = L"watched/" + std::to_wstring(i) + L".txt";
        write(name, "bad");
        ASSERT_TRUE(reports(name, Verdict::malicious));
        ASSERT_FALSE(was_scanned(L"watched/huge.bin"));
    }
    EXPECT_TRUE(reports(L"watched/huge.bin", Verdict::clean));
}

TEST_F(LiveScanOfLargeFiles, ChecksAllOfThem)
{
    start();
    for (int i = 0; i < 250; ++i) {
        write(L"watched/" + std::to_wstring(i) + L".txt",
              i % 2 == 0 ? "this one is bad" : "this one is fine");
    }
    for (int i = 0; i < 250; ++i) {
        ASSERT_TRUE(reports(L"watched/" + std::to_wstring(i) + L".txt",
                            i % 2 == 0 ? Verdict::suspicious : Verdict::clean))
            << i;
    }
}

// A search through a folder can find many more large files than ICE has room for.
TEST_F(LiveScanOfLargeFiles, FindsThemInAFolderThatWasMovedHere)
{
    for (int i = 0; i < 250; ++i) {
        write(L"elsewhere/box/" + std::to_wstring(i) + L".txt", "this one is bad");
    }
    start();
    MoveFileW(in_folder(L"elsewhere/box").c_str(), in_folder(L"watched/box").c_str());

    for (int i = 0; i < 250; ++i) {
        ASSERT_TRUE(reports(L"watched/box/" + std::to_wstring(i) + L".txt", Verdict::suspicious))
            << i;
    }
}

// Reading a huge download again and again while it grows would be a waste.
TEST_F(LiveScanOfLargeFiles, WaitsUntilNobodyWritesToThem)
{
    start();
    const HANDLE file =
        CreateFileW(in_folder(L"watched/download.bin").c_str(), GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_NEW, 0, nullptr);
    ASSERT_NE(file, INVALID_HANDLE_VALUE);
    DWORD written = 0;
    WriteFile(file, "the rest of this file is ", 25, &written, nullptr);
    Sleep(1000);
    EXPECT_FALSE(was_scanned(L"watched/download.bin"));
    WriteFile(file, "bad", 3, &written, nullptr);
    CloseHandle(file);

    EXPECT_TRUE(reports(L"watched/download.bin", Verdict::suspicious));
}

TEST_F(LiveScanOfLargeFiles, ChecksOneAgainThatChangesInTheMeantime)
{
    start();
    start_with_huge_file(L"watched/huge.bin", 40);
    append(L"watched/huge.bin", "bad");

    EXPECT_TRUE(reports(L"watched/huge.bin", Verdict::suspicious));
}

TEST_F(LiveScanOfLargeFiles, StopsInTheMiddleOfOne)
{
    start();
    start_with_huge_file(L"watched/huge.bin", 200);
    const auto before = std::chrono::steady_clock::now();
    live_.reset();

    EXPECT_FALSE(was_scanned(L"watched/huge.bin"));
    EXPECT_LT(std::chrono::steady_clock::now() - before, 5s);
}

// A small archive can have a lot in it. ICE notices that after a while, and starts again in steps.
TEST_F(LiveScanTest, LooksIntoArchives)
{
    settings_.large_file = 1024 * 1024;
    TestZip small;
    small.add_deflated("evil.txt", "bad");
    TestZip large;
    large.add("text.txt", deflated_run('0', 20'000'000), TestZip::deflate, 20'000'000);
    large.add_deflated("evil.txt", "bad");
    start();
    write(L"watched/small.zip", small.build());
    write(L"watched/large.zip", large.build());

    EXPECT_TRUE(reports(L"watched/small.zip", Verdict::malicious));
    EXPECT_TRUE(reports(L"watched/large.zip", Verdict::malicious));
}

TEST_F(LiveScanTest, DoesNotCallAFileCleanThatIsTooLarge)
{
    settings_.largest_file = 10;
    start();
    write(L"watched/small.txt", "0123456789");
    write(L"watched/large.txt", "0123456789a");

    EXPECT_TRUE(reports(L"watched/small.txt", Verdict::clean));
    EXPECT_TRUE(reports(L"watched/large.txt", Verdict::error));
}

TEST_F(LiveScanTest, WorksAgainAfterAQuietTime)
{
    settings_.stay_ready_for = 1ms;
    start();
    for (const std::wstring name : {L"watched/a.txt", L"watched/b.txt", L"watched/c.txt"}) {
        write(name, "bad");
        EXPECT_TRUE(reports(name, Verdict::malicious));
        Sleep(50);
    }
}

TEST_F(LiveScanTest, WatchesSeveralFolders)
{
    write(L"second/old.txt", "bad");
    start({in_folder(L"watched"), in_folder(L"second")});
    write(L"watched/a.txt", "bad");
    write(L"second/b.txt", "bad");

    EXPECT_TRUE(reports(L"watched/a.txt", Verdict::malicious));
    EXPECT_TRUE(reports(L"second/b.txt", Verdict::malicious));
}

TEST_F(LiveScanTest, StopsInTheMiddleOfItsWork)
{
    start();
    for (int i = 0; i < 500; ++i) {
        write(L"watched/" + std::to_wstring(i) + L".txt", "good");
    }
    const auto before = std::chrono::steady_clock::now();
    live_.reset();

    EXPECT_LT(std::chrono::steady_clock::now() - before, 5s);
}

// Another antivirus could take the worker away. The user has to know about that, and ICE goes
// on as soon as the worker is back.
TEST_F(LiveScanTest, SaysWhenTheWorkerIsMissing)
{
    const std::filesystem::path program = in_folder(L"ice-worker.exe");
    std::filesystem::copy_file(worker_.program, program);
    worker_.program = program;
    settings_.stay_ready_for = 1ms;
    start();
    write(L"watched/a.txt", "bad");
    EXPECT_TRUE(reports(L"watched/a.txt", Verdict::malicious));
    Sleep(100);

    problems_expected_ = true;
    const std::filesystem::path elsewhere = in_folder(L"elsewhere.exe");
    ASSERT_TRUE(MoveFileW(program.c_str(), elsewhere.c_str()));
    write(L"watched/b.txt", "bad");
    Sleep(500);
    EXPECT_FALSE(was_scanned(L"watched/b.txt"));
    ASSERT_TRUE(MoveFileW(elsewhere.c_str(), program.c_str()));

    EXPECT_TRUE(reports(L"watched/b.txt", Verdict::malicious));
    live_.reset();
    ASSERT_EQ(problems_.size(), 1U);
    EXPECT_NE(problems_[0].find("ice-worker.exe is missing"), std::string::npos) << problems_[0];
}

// Under another name, ICE wouldn't find the files anymore.
TEST_F(LiveScanTest, HoldsOnToItsFolder)
{
    start();
    EXPECT_FALSE(MoveFileW(in_folder(L"watched").c_str(), in_folder(L"moved").c_str()));
    live_.reset();
    EXPECT_TRUE(MoveFileW(in_folder(L"watched").c_str(), in_folder(L"moved").c_str()));
}

TEST_F(LiveScanTest, WorksWithoutAFolderThatIsMissing)
{
    problems_expected_ = true;
    start({in_folder(L"missing"), in_folder(L"watched")});
    write(L"watched/a.txt", "bad");

    EXPECT_TRUE(reports(L"watched/a.txt", Verdict::malicious));
    ASSERT_EQ(problems_.size(), 1U);
    EXPECT_NE(problems_[0].find("missing"), std::string::npos);
    EXPECT_THROW(start({in_folder(L"missing")}), std::runtime_error);
}

} // namespace
