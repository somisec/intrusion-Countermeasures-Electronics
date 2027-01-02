// SPDX-License-Identifier: GPL-3.0-or-later
//
// ICE in the background hears about programs from a service. Here, the tests take the place of the
// service, and say whatever they want about a program. program_reporter_test.cpp has the real one.
#include "ice/platform/checked_files_store.h"
#include "ice/platform/program_watch.h"
#include "ice/platform/trusted_files.h"

#include "accounts.h"
#include "core_path.h"
#include "ice/byte_io.h"
#include "ice/program_news.h"
#include "pipe.h"
#include "program_pipe.h"
#include "temp_folder.h"
#include "unique_handle.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using ice::CodeLoaded;
using ice::NewsLost;
using ice::ProgramNews;
using ice::ProgramStarted;
using ice::Verdict;
using ice::platform::FoundProgram;
using ice::platform::Pipe;
using ice::platform::ProgramWatch;
using ice::platform::ScanWorkers;
using ice::platform::UniqueHandle;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

// A harmless program that runs until the test is over.
class TestProgram {
public:
    explicit TestProgram(const std::filesystem::path& file, std::wstring command = L"a.exe")
    {
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        EXPECT_TRUE(CreateProcessW(file.c_str(), command.data(), nullptr, nullptr, FALSE,
                                   CREATE_NO_WINDOW, nullptr, L"C:\\", &startup, &info_));
        news.process = info_.dwProcessId;
        FILETIME start{};
        FILETIME ignored{};
        GetProcessTimes(info_.hProcess, &start, &ignored, &ignored, &ignored);
        news.time = static_cast<std::uint64_t>(start.dwHighDateTime) << 32 | start.dwLowDateTime;
        news.file = as_in_the_core(file);
        news.command = letters(command);
        news.parent_file = u"\\Device\\Somewhere\\parent.exe";
    }
    ~TestProgram()
    {
        end();
        CloseHandle(info_.hProcess);
        CloseHandle(info_.hThread);
    }
    TestProgram(const TestProgram&) = delete;
    TestProgram& operator=(const TestProgram&) = delete;

    void end()
    {
        TerminateProcess(info_.hProcess, 0);
        WaitForSingleObject(info_.hProcess, 20'000);
    }

    [[nodiscard]] bool runs(DWORD wait = 0) const
    {
        return WaitForSingleObject(info_.hProcess, wait) == WAIT_TIMEOUT;
    }

    // The same program with another command, because the real one would do harm.
    [[nodiscard]] ProgramStarted pretends(const std::u16string& command,
                                          const std::u16string& name = u"") const
    {
        ProgramStarted other = news;
        other.command = command;
        if (!name.empty()) {
            other.file = u"\\Device\\Somewhere\\" + name;
        }
        return other;
    }

    ProgramStarted news;

private:
    PROCESS_INFORMATION info_{};
};

class ProgramWatchTest : public TempFolder {
protected:
    ProgramWatchTest()
        : settings_{.time_between_tries = 50ms,
                    .name_of_pipe = std::format(L"\\\\.\\pipe\\{}", folder().filename().native()),
                    .owner_of_pipe = ice::platform::id_of_this_user()}
    {
        std::filesystem::copy_file(std::filesystem::path(ICE_TEST_PROGRAM).make_preferred(),
                                   in_folder(L"a.exe"));
    }

    void start()
    {
        workers_.emplace(worker_);
        watch_.emplace(
            knowledge_, trusted_, *workers_,
            [this](const FoundProgram& program) {
                const std::scoped_lock lock(mutex_);
                programs_.push_back(program);
            },
            [this](const std::filesystem::path& path, const ice::ScanResult& result) {
                const std::scoped_lock lock(mutex_);
                files_.emplace_back(path, result);
            },
            [this](const std::string& problem) {
                const std::scoped_lock lock(mutex_);
                problems_.push_back(problem);
            },
            settings_);
    }

    // Waits until ICE opens the pipe.
    Pipe wait_for_ice(const std::wstring& owner = ice::platform::id_of_this_user())
    {
        if (!watch_) {
            start();
        }
        PSECURITY_DESCRIPTOR security = nullptr;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            std::format(L"O:{}D:(A;;GA;;;WD)", owner).c_str(), SDDL_REVISION_1, &security, nullptr);
        const std::unique_ptr<void, decltype(&LocalFree)> memory(security, LocalFree);
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), security, FALSE};
        UniqueHandle pipe(CreateNamedPipeW(settings_.name_of_pipe.c_str(),
                                           PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED,
                                           PIPE_TYPE_BYTE, 4, 65536, 0, 0, &attributes));
        EXPECT_TRUE(pipe.valid()) << GetLastError();
        EXPECT_TRUE(ice::platform::wait_for_other_end(pipe.get(), nothing_.get()));
        return Pipe(std::move(pipe), 0);
    }

    // The same, and the service says hello.
    void connect(std::uint32_t version = ice::platform::version_of_news)
    {
        service_.emplace(wait_for_ice());
        ice::ByteWriter writer;
        writer.number32(version);
        service_->send(writer.result());
    }

    void tell(const ProgramNews& news)
    {
        if (!service_) {
            connect();
        }
        service_->send(to_bytes(news));
    }

    template <typename Item> std::vector<Item> wait_for(std::vector<Item>& items, std::size_t count)
    {
        const Clock::time_point start = Clock::now();
        while (Clock::now() - start < 10s) {
            {
                const std::scoped_lock lock(mutex_);
                if (items.size() >= count) {
                    return items;
                }
            }
            std::this_thread::sleep_for(5ms);
        }
        ADD_FAILURE() << "there should be " << count << ", " << what_went_wrong();
        return std::vector<Item>(count);
    }
    std::vector<FoundProgram> programs(std::size_t count) { return wait_for(programs_, count); }
    std::vector<std::pair<std::filesystem::path, ice::ScanResult>> files(std::size_t count)
    {
        return wait_for(files_, count);
    }
    std::string problem() { return wait_for(problems_, 1).front(); }
    std::string what_went_wrong()
    {
        const std::scoped_lock lock(mutex_);
        return problems_.empty() ? "without a problem" : problems_.back();
    }

    // Everything that the service has said before this is done when ICE has checked this file.
    void wait_until_it_is_done()
    {
        std::size_t count = 0;
        {
            const std::scoped_lock lock(mutex_);
            count = files_.size();
        }
        const std::filesystem::path last = write(std::format(L"last-{}.dll", count), "last");
        tell(CodeLoaded{1, as_in_the_core(last)});
        const Clock::time_point start = Clock::now();
        while (Clock::now() - start < 10s) {
            {
                const std::scoped_lock lock(mutex_);
                if (!files_.empty() && files_.back().first.filename() == last.filename()) {
                    files_.pop_back();
                    return;
                }
            }
            std::this_thread::sleep_for(5ms);
        }
        ADD_FAILURE() << "ICE doesn't check files, " << what_went_wrong();
    }

    std::filesystem::path program() const { return in_folder(L"a.exe"); }

    ice::Knowledge knowledge_;
    ice::platform::TrustedFiles trusted_{in_folder(L"trusted.txt")};
    ice::platform::WorkerSettings worker_ = worker_with_rules(R"(
        rule evil { meta: description = "Something evil" ice_verdict = "malicious"
                    strings: $a = "EV\x49L-FILE" condition: $a }
        rule strange { meta: description = "Something strange"
                       strings: $a = "STRANGE-FILE" condition: $a })");
    ProgramWatch::Settings settings_;
    std::optional<ScanWorkers> workers_;
    UniqueHandle nothing_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};

    std::mutex mutex_;
    std::vector<FoundProgram> programs_;
    std::vector<std::pair<std::filesystem::path, ice::ScanResult>> files_;
    std::vector<std::string> problems_;

    std::optional<ProgramWatch> watch_; // has to end before the others
    std::optional<Pipe> service_;
};

// In the real command, there is no ~. See builtin_rules_test.cpp for the reason.
std::u16string whole(std::u16string_view text)
{
    std::u16string result(text);
    std::erase(result, u'~');
    return result;
}

TEST_F(ProgramWatchTest, EndsAProgramWithAMaliciousCommand)
{
    const TestProgram bad(program());
    const TestProgram good(program());
    tell(good.pretends(u"vssadmin list shadows", u"vssadmin.exe"));
    tell(bad.pretends(whole(u"vssadmin del~ete shadows /all\t/quiet"), u"vssadmin.exe"));

    const FoundProgram found = programs(1).front();
    EXPECT_EQ(found.name, "vssadmin.exe");
    EXPECT_TRUE(found.command.ends_with(" shadows /all /quiet")) << found.command;
    EXPECT_TRUE(found.started_by.ends_with("parent.exe")) << found.started_by;
    EXPECT_EQ(found.result.verdict(), Verdict::malicious);
    EXPECT_EQ(found.state, FoundProgram::State::was_ended);
    EXPECT_FALSE(bad.runs(10'000));
    EXPECT_TRUE(good.runs());
}

TEST_F(ProgramWatchTest, OnlyReportsASuspiciousCommand)
{
    const TestProgram running(program());
    tell(running.pretends(u"bcdedit /set recoveryenabled no", u"bcdedit.exe"));

    const FoundProgram found = programs(1).front();
    EXPECT_EQ(found.result.verdict(), Verdict::suspicious);
    EXPECT_EQ(found.state, FoundProgram::State::runs);
    wait_until_it_is_done();
    EXPECT_TRUE(running.runs());
}

// Windows uses the number of a program again after its end, and then it belongs to another one.
TEST_F(ProgramWatchTest, NeverEndsAnotherProgram)
{
    const TestProgram running(program());
    ProgramStarted old = running.pretends(whole(u"wmic shadowcopy del~ete"), u"wmic.exe");
    old.time -= 50'000'000; // five seconds
    tell(old);
    EXPECT_EQ(programs(1).front().state, FoundProgram::State::was_over);

    // Nobody knows when this one has started, and the file is different.
    old.time = 0;
    tell(old);
    EXPECT_EQ(programs(2).back().state, FoundProgram::State::was_over);
    wait_until_it_is_done();
    EXPECT_TRUE(running.runs());
}

TEST_F(ProgramWatchTest, SaysIfAProgramWasFaster)
{
    TestProgram running(program());
    running.end();
    tell(running.pretends(whole(u"wmic shadowcopy del~ete"), u"wmic.exe"));
    EXPECT_EQ(programs(1).front().state, FoundProgram::State::was_over);
}

TEST_F(ProgramWatchTest, AcceptsACommandThatTheUserTrusts)
{
    const TestProgram running(program());
    const ProgramStarted news =
        running.pretends(u"bcdedit /set recoveryenabled no", u"bcdedit.exe");
    tell(news);
    trusted_.add(programs(1).front().to_trust, "my own command");
    tell(news);
    wait_until_it_is_done();
    EXPECT_EQ(programs(1).size(), 1U);
}

// Windows only reports the start of a long command. An attacker could hide behind that.
TEST_F(ProgramWatchTest, ReadsTheRestOfALongCommand)
{
    if (on_wine()) {
        GTEST_SKIP() << "Wine only gives the command of a program to the program itself";
    }
    std::wstring command = L"bcdedit " + std::wstring(3'000, L'x') + L" /set recoveryenabled no";
    const TestProgram running(program(), command);
    ProgramStarted news = running.pretends(letters(command.substr(0, 1024)), u"bcdedit.exe");
    news.is_cut = true;
    tell(news);
    EXPECT_TRUE(programs(1).front().command.ends_with("recoveryenabled no"));

    // The program itself can write something else there, and then ICE doesn't believe it.
    news.command[0] = u'B';
    tell(news);
    wait_until_it_is_done();
    EXPECT_EQ(programs(1).size(), 1U);
}

TEST_F(ProgramWatchTest, EndsAProgramWithAMaliciousFile)
{
    std::ofstream(program(), std::ios::binary | std::ios::app) << "EV" << "IL-FILE";
    const TestProgram first(program());
    const TestProgram second(program());
    tell(first.news);
    const auto [path, result] = files(1).front();
    EXPECT_EQ(path.filename(), L"a.exe");
    ASSERT_EQ(result.verdict(), Verdict::malicious);
    EXPECT_EQ(result.reasons().back().detail, "it was running, so ICE has ended it");
    EXPECT_FALSE(first.runs(10'000));

    // And once more, every time when it starts.
    tell(second.news);
    EXPECT_EQ(files(2).back().second.verdict(), Verdict::malicious);
    EXPECT_FALSE(second.runs(10'000));
}

TEST_F(ProgramWatchTest, AcceptsAFileThatTheUserTrusts)
{
    std::ofstream(program(), std::ios::binary | std::ios::app) << "EV" << "IL-FILE";
    trusted_.add(program());
    const TestProgram running(program());
    tell(running.news);
    EXPECT_EQ(files(1).size(), 1U);
    wait_until_it_is_done();
    EXPECT_TRUE(running.runs());
}

TEST_F(ProgramWatchTest, ChecksEveryFileOnlyOnce)
{
    const TestProgram running(program());
    for (int i = 0; i < 20; ++i) {
        tell(running.news);
        tell(CodeLoaded{running.news.process, running.news.file});
    }
    wait_until_it_is_done();
    const std::scoped_lock lock(mutex_);
    EXPECT_LE(files_.size(), 2U); // the library can be first, because it's in another list
}

TEST_F(ProgramWatchTest, ChecksLibraries)
{
    const TestProgram running(program());
    tell(CodeLoaded{running.news.process, as_in_the_core(write(L"b.dll", "STRANGE-FILE"))});
    EXPECT_EQ(files(1).front().second.verdict(), Verdict::suspicious);
    EXPECT_TRUE(running.runs());
}

// Otherwise, ICE would read hundreds of files after every start of the PC.
TEST_F(ProgramWatchTest, RemembersCleanFiles)
{
    settings_.memory = in_folder(L"memory");
    const TestProgram running(program());
    tell(running.news);
    ASSERT_EQ(files(1).size(), 1U);
    const bool can_remember =
        !files(1).front().second.sha256() || ice::platform::drive_counts_changes(program());
    service_.reset();
    watch_.reset(); // this writes it down

    files_.clear();
    tell(running.news);
    ASSERT_EQ(files(1).size(), 1U);
    if (can_remember && !std::filesystem::is_empty(settings_.memory)) {
        EXPECT_TRUE(files(1).front().second.unchanged());
    }
}

TEST_F(ProgramWatchTest, ReportsAPartOfWindowsInTheWrongFolder)
{
    const std::filesystem::path fake = in_folder(L"svchost.exe");
    std::filesystem::copy_file(program(), fake);
    const TestProgram running(fake);
    tell(running.news);
    const ice::ScanResult result = files(1).front().second;
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    EXPECT_TRUE(running.runs());
}

TEST_F(ProgramWatchTest, TellsTheUserIfSomethingGotLost)
{
    tell(NewsLost{});
    EXPECT_TRUE(problem().find("didn't hear about every program") != std::string::npos);
}

// Any program can make a pipe with this name, and then it could say whatever it wants.
TEST_F(ProgramWatchTest, DoesNotListenToSomebodyElse)
{
    settings_.owner_of_pipe = L"S-1-5-80-1-2-3-4-5";
    const Pipe pipe = wait_for_ice();
    EXPECT_TRUE(problem().find("another program") != std::string::npos) << problem();
}

TEST_F(ProgramWatchTest, DoesNotListenToAnotherVersion)
{
    connect(ice::platform::version_of_news + 1);
    EXPECT_TRUE(problem().find("another version") != std::string::npos) << problem();
}

TEST_F(ProgramWatchTest, GoesOnAfterNonsense)
{
    connect();
    service_->send(std::vector<std::uint8_t>{1, 2, 3});
    EXPECT_FALSE(problem().empty());
    service_.reset();

    const TestProgram running(program());
    tell(running.news); // ICE has come back
    EXPECT_EQ(files(1).size(), 1U);
}

TEST_F(ProgramWatchTest, StopsAtAnyTime)
{
    start();
    std::this_thread::sleep_for(20ms);
    watch_.reset(); // while it looks for the service

    connect();
    std::this_thread::sleep_for(20ms);
    const Clock::time_point start = Clock::now();
    watch_.reset(); // while it listens
    EXPECT_LT(Clock::now() - start, 10s);
}

} // namespace
