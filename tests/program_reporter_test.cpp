// SPDX-License-Identifier: GPL-3.0-or-later
//
// The inside of ice-service.exe with the real reports of Windows. Only an administrator can get
// them, so most PCs skip these tests. GitHub's machines don't.
#include "ice/platform/background.h"
#include "ice/platform/program_reporter.h"

#include "accounts.h"
#include "core_path.h"
#include "ice/program_news.h"
#include "news_listener.h"
#include "pipe.h"
#include "report_session.h"
#include "temp_folder.h"
#include "unique_handle.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace {

using ice::CodeLoaded;
using ice::NewsLost;
using ice::ProgramNews;
using ice::ProgramStarted;
using ice::platform::NewsListener;
using ice::platform::UniqueHandle;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

std::filesystem::path test_program()
{
    return std::filesystem::path(ICE_TEST_PROGRAM).make_preferred();
}

// A harmless program that runs until the test is over.
class RunningTestProgram {
public:
    // Without a parent, this one is the parent.
    explicit RunningTestProgram(std::wstring command, HANDLE parent = nullptr)
    {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        std::vector<std::max_align_t> memory(size / sizeof(std::max_align_t) + 1);
        auto* const list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(memory.data());
        InitializeProcThreadAttributeList(list, 1, 0, &size);
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        if (parent != nullptr) {
            UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &parent,
                                      sizeof(parent), nullptr, nullptr);
            startup.lpAttributeList = list;
        }
        EXPECT_TRUE(CreateProcessW(test_program().c_str(), command.data(), nullptr, nullptr, FALSE,
                                   CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr,
                                   L"C:\\", &startup.StartupInfo, &info_))
            << GetLastError();
        DeleteProcThreadAttributeList(list);
    }
    ~RunningTestProgram()
    {
        TerminateProcess(info_.hProcess, 0);
        WaitForSingleObject(info_.hProcess, 20'000);
        CloseHandle(info_.hProcess);
        CloseHandle(info_.hThread);
    }
    RunningTestProgram(const RunningTestProgram&) = delete;
    RunningTestProgram& operator=(const RunningTestProgram&) = delete;

    [[nodiscard]] std::uint32_t id() const noexcept { return info_.dwProcessId; }
    [[nodiscard]] HANDLE handle() const noexcept { return info_.hProcess; }

private:
    PROCESS_INFORMATION info_{};
};

// Collects everything that the service says to this user.
class Listener {
public:
    explicit Listener(const std::wstring& pipe) : thread_([this, pipe] { listen(pipe); }) {}
    ~Listener() { SetEvent(stop_.get()); }

    Listener(const Listener&) = delete;
    Listener& operator=(const Listener&) = delete;

    // Gives nothing if that doesn't happen for a long time.
    template <typename News, typename Condition> std::optional<News> wait_for(Condition is_it)
    {
        const Clock::time_point start = Clock::now();
        while (Clock::now() - start < 20s) {
            {
                const std::scoped_lock lock(mutex_);
                for (const ProgramNews& news : news_) {
                    if (const auto* const item = std::get_if<News>(&news);
                        item != nullptr && is_it(*item)) {
                        return *item;
                    }
                }
            }
            std::this_thread::sleep_for(5ms);
        }
        return std::nullopt;
    }

    std::optional<ProgramStarted> wait_for_start(const RunningTestProgram& program)
    {
        return wait_for<ProgramStarted>(
            [&program](const ProgramStarted& news) { return news.process == program.id(); });
    }

    std::optional<CodeLoaded> wait_for_file(const std::filesystem::path& file)
    {
        return wait_for<CodeLoaded>([path = as_in_the_core(file)](const CodeLoaded& news) {
            return news.file == path && news.process == GetCurrentProcessId();
        });
    }

    std::vector<ProgramNews> everything()
    {
        const std::scoped_lock lock(mutex_);
        return news_;
    }

private:
    // The service makes the pipe as soon as it knows the first program of this user.
    std::optional<NewsListener> wait_for_service(const std::wstring& pipe) const
    {
        while (WaitForSingleObject(stop_.get(), 5) == WAIT_TIMEOUT) {
            if (std::optional<NewsListener> listener =
                    NewsListener::open(pipe, ice::platform::id_of_this_user(), stop_.get())) {
                return listener;
            }
        }
        return std::nullopt;
    }

    void listen(const std::wstring& pipe)
    {
        try {
            std::optional<NewsListener> listener = wait_for_service(pipe);
            while (listener) {
                ProgramNews news = listener->next();
                const std::scoped_lock lock(mutex_);
                news_.push_back(std::move(news));
            }
        } catch (const ice::platform::PipeSilent&) {
            return; // the test is over
        } catch (const ice::platform::PipeClosed&) {
            return; // the service is
        } catch (const std::exception& error) {
            ADD_FAILURE() << error.what();
        }
    }

    std::mutex mutex_;
    std::vector<ProgramNews> news_;
    const UniqueHandle stop_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::jthread thread_;
};

class ProgramReporterTest : public TempFolder {
protected:
    void SetUp() override
    {
        if (on_wine() || !ice::platform::has_all_rights()) {
            GTEST_SKIP() << "only an administrator can hear about programs";
        }
        start();
    }
    void TearDown() override { stop(); }

    void start()
    {
        ResetEvent(stop_.get());
        ResetEvent(ready_.get());
        reporter_ = std::jthread([this] {
            try {
                ice::platform::report_programs(settings_, stop_.get(),
                                               [this] { SetEvent(ready_.get()); });
            } catch (const std::exception& error) {
                ADD_FAILURE() << error.what();
            }
        });
        ASSERT_EQ(WaitForSingleObject(ready_.get(), 20'000), WAIT_OBJECT_0);
    }

    void stop()
    {
        SetEvent(stop_.get());
        if (reporter_.joinable()) {
            reporter_.join();
        }
    }

    [[nodiscard]] std::wstring pipe() const
    {
        return settings_.name_of_pipes + ice::platform::id_of_this_user();
    }

    const ice::platform::ReporterSettings settings_{
        .name_of_session = std::format(L"ICE test {}", GetCurrentProcessId()),
        .name_of_pipes = std::format(L"\\\\.\\pipe\\ICE test {} ", GetCurrentProcessId())};

private:
    const UniqueHandle stop_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    const UniqueHandle ready_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::jthread reporter_;
};

std::filesystem::path path_of_this_test()
{
    return ice::platform::path_of_this_program();
}

TEST_F(ProgramReporterTest, TellsWhatStarts)
{
    Listener listener(pipe());
    const std::wstring command = LR"("some program" with "two words" and Blåbär 日本)";
    const RunningTestProgram program(command);
    const std::optional<ProgramStarted> news = listener.wait_for_start(program);
    ASSERT_TRUE(news);
    EXPECT_EQ(news->file, as_in_the_core(test_program()));
    EXPECT_EQ(news->command, letters(command));
    EXPECT_FALSE(news->is_cut);
    EXPECT_EQ(news->parent, GetCurrentProcessId());
    EXPECT_EQ(news->parent_file, as_in_the_core(path_of_this_test()));
    EXPECT_EQ(news->real_parent_file, u"");

    FILETIME start{};
    FILETIME ignored{};
    ASSERT_TRUE(GetProcessTimes(program.handle(), &start, &ignored, &ignored, &ignored));
    const auto time = static_cast<std::int64_t>(
        static_cast<std::uint64_t>(start.dwHighDateTime) << 32 | start.dwLowDateTime);
    EXPECT_LT(std::abs(static_cast<std::int64_t>(news->time) - time), 1'000'000)
        << "in steps of 100 nanoseconds";
}

TEST_F(ProgramReporterTest, KnowsWhatRunsAlready)
{
    stop();
    const RunningTestProgram program(L"it was here before");
    start();
    Listener listener(pipe());
    const std::optional<ProgramStarted> news = listener.wait_for_start(program);
    ASSERT_TRUE(news);
    EXPECT_EQ(news->file, as_in_the_core(test_program()));
    EXPECT_EQ(news->command, u"it was here before");
    EXPECT_EQ(news->time, 0U);
}

// ICE in the background can start later than the service.
TEST_F(ProgramReporterTest, TellsNewListenersWhatTheyHaveMissed)
{
    const RunningTestProgram program(L"first");
    Listener first(pipe());
    ASSERT_TRUE(first.wait_for_start(program));
    Listener second(pipe());
    const std::optional<ProgramStarted> news = second.wait_for_start(program);
    ASSERT_TRUE(news);
    EXPECT_EQ(news->command, u"first");
    EXPECT_NE(news->time, 0U);

    const RunningTestProgram another(L"second");
    EXPECT_TRUE(first.wait_for_start(another));
    EXPECT_TRUE(second.wait_for_start(another));
}

TEST_F(ProgramReporterTest, CutsALongCommand)
{
    Listener listener(pipe());
    const RunningTestProgram program(L"start " + std::wstring(20'000, L'x'));
    const std::optional<ProgramStarted> news = listener.wait_for_start(program);
    ASSERT_TRUE(news);
    EXPECT_TRUE(news->is_cut);
    EXPECT_EQ(news->command.size(), 1024U);
    EXPECT_TRUE(news->command.starts_with(u"start xxx"));
}

// Malware does this to look as if somebody else had started it.
TEST_F(ProgramReporterTest, KnowsWhoReallyStartedAProgram)
{
    Listener listener(pipe());
    const RunningTestProgram wrong_parent(L"parent");
    ASSERT_TRUE(listener.wait_for_start(wrong_parent));
    const RunningTestProgram program(L"child", wrong_parent.handle());
    const std::optional<ProgramStarted> news = listener.wait_for_start(program);
    ASSERT_TRUE(news);
    EXPECT_EQ(news->parent, wrong_parent.id());
    EXPECT_EQ(news->parent_file, as_in_the_core(test_program()));
    EXPECT_EQ(news->real_parent_file, as_in_the_core(path_of_this_test()));
}

class LoadedFile {
public:
    explicit LoadedFile(const std::filesystem::path& path)
        : module_(LoadLibraryExW(path.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES))
    {
        EXPECT_NE(module_, nullptr) << GetLastError();
    }
    ~LoadedFile() { FreeLibrary(module_); }

    LoadedFile(const LoadedFile&) = delete;
    LoadedFile& operator=(const LoadedFile&) = delete;

private:
    HMODULE module_;
};

TEST_F(ProgramReporterTest, TellsAboutLibraries)
{
    Listener listener(pipe());
    std::filesystem::copy_file(test_program(), in_folder(L"library.dll"));
    const LoadedFile from_windows(L"C:\\Windows\\System32\\winmm.dll");
    const LoadedFile library(in_folder(L"library.dll"));
    ASSERT_TRUE(listener.wait_for_file(in_folder(L"library.dll")));
    for (const ProgramNews& news : listener.everything()) {
        if (const auto* const code = std::get_if<CodeLoaded>(&news)) {
            EXPECT_EQ(code->file.find(u"winmm.dll"), std::u16string::npos);
        }
    }
}

// A folder in a folder in a folder... Most programs can't even open such a file.
TEST_F(ProgramReporterTest, HearsAboutFilesWithALongPath)
{
    Listener listener(pipe());
    std::filesystem::path path = folder();
    while (path.native().size() < 30'000) {
        path /= std::wstring(200, L'x');
        ASSERT_TRUE(CreateDirectoryW(path.c_str(), nullptr)) << GetLastError();
    }
    path /= L"library.dll";
    ASSERT_TRUE(CopyFileW(test_program().c_str(), path.c_str(), TRUE)) << GetLastError();
    const LoadedFile library(path);
    EXPECT_TRUE(listener.wait_for_file(path));
}

// An administrator can do that, for example with Windows' own logman.
TEST_F(ProgramReporterTest, GoesOnIfSomebodyEndsTheSession)
{
    Listener listener(pipe());
    const RunningTestProgram before(L"before");
    ASSERT_TRUE(listener.wait_for_start(before));
    ice::platform::end_report_session(settings_.name_of_session);
    EXPECT_TRUE(listener.wait_for<NewsLost>([](const NewsLost&) { return true; }));
    for (int i = 0; i < 20; ++i) { // it takes a moment
        const RunningTestProgram program(std::format(L"again {}", i));
        std::this_thread::sleep_for(500ms);
        for (const ProgramNews& news : listener.everything()) {
            const auto* const started = std::get_if<ProgramStarted>(&news);
            if (started != nullptr && started->process == program.id()) {
                EXPECT_EQ(started->parent_file, as_in_the_core(path_of_this_test()));
                return;
            }
        }
    }
    FAIL() << "nobody tells about programs anymore";
}

// If the service crashes, its session stays.
TEST_F(ProgramReporterTest, TakesTheSessionOfAnOldOne)
{
    stop();
    const ice::platform::ReportSession old(settings_.name_of_session, [](const auto&) {});
    start();
    EXPECT_EQ(WaitForSingleObject(old.has_ended(), 20'000), WAIT_OBJECT_0);
    Listener listener(pipe());
    const RunningTestProgram program(L"a");
    EXPECT_TRUE(listener.wait_for_start(program));
}

} // namespace
