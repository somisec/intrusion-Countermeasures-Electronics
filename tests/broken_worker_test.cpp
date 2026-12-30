// SPDX-License-Identifier: GPL-3.0-or-later
//
// Somebody can make a file that breaks the worker, on purpose or not. ICE has to notice that,
// say something about the file, and go on with the others.
#include "ice/platform/file_hash.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/parallel_scan.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/text.h"

#include "temp_folder.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using ice::ScanResult;
using ice::Verdict;
using ice::platform::FileScanner;
using ice::platform::NoWorker;
using ice::platform::ScanWorkers;
using namespace std::chrono_literals;

class BrokenWorker : public TempFolder {
protected:
    [[nodiscard]] ScanWorkers& workers()
    {
        if (!workers_) {
            workers_.emplace(settings_);
        }
        return *workers_;
    }
    [[nodiscard]] ScanResult scan(const std::filesystem::path& path)
    {
        return FileScanner(knowledge_, workers()).scan(path);
    }

    static void expect_that_it_broke_the_worker(const ScanResult& result, const std::string& name,
                                                const std::string& problem = "it has ended")
    {
        EXPECT_EQ(result.verdict(), Verdict::suspicious) << name;
        ASSERT_EQ(result.reasons().size(), 1U) << name;
        const std::string& reason = result.reasons()[0].detail;
        EXPECT_NE(reason.find("(breaks_the_worker)"), std::string::npos) << name << ": " << reason;
        EXPECT_NE(reason.find(problem), std::string::npos) << name << ": " << reason;
        EXPECT_TRUE(result.sha256().has_value()) << name; // so the user can trust the file
    }

    ice::Knowledge knowledge_;
    ice::platform::WorkerSettings settings_ = obedient_worker();
    std::optional<ScanWorkers> workers_;
};

TEST_F(BrokenWorker, IsAReasonToReportTheFile)
{
    std::vector<std::pair<std::string, std::string>> files{
        {"crash now", "it has ended"},
        {"abort", "it has ended"},
        {"leave", "it has ended"},
        {"garbage", "it sends far too much"},
        {"lie: not done yet", "it says something that can't be true"},
        {"lie: stopped", "it says something that can't be true"},
        {"lie: details", "it says something that nobody has asked for"},
        {"lie: archive details", "it says something that nobody has asked for"},
        {"lie: endless archive", "it says far too much about the files in there"},
        {"lie: huge names", "it says far too much about the files in there"},
    };
    if (!on_wine()) {
        files.emplace_back("much memory", "it has ended"); // Wine has no limit for that
    }
    FileScanner scanner(knowledge_, workers());
    for (const auto& [text, problem] : files) {
        expect_that_it_broke_the_worker(scanner.scan(write(L"attack.txt", text)), text, problem);
        EXPECT_EQ(scanner.scan(write(L"harmless.txt", "harmless")).verdict(), Verdict::clean);
    }
}

TEST_F(BrokenWorker, CanAlsoBeOneThatHangs)
{
    settings_.longest_silence = 1s; // nobody wants to wait for minutes here
    expect_that_it_broke_the_worker(scan(write(L"attack.txt", "hang")), "hang",
                                    "it doesn't answer anymore");
}

TEST_F(BrokenWorker, DoesNotMatterIfTheUserTrustsTheFile)
{
    const std::filesystem::path path = write(L"a.txt", "crash now");
    knowledge_.trusted = ice::HashList("trusted", {ice::start_of(ice::platform::hash_file(path))});

    const ScanResult result = scan(path);
    EXPECT_EQ(result.verdict(), Verdict::clean);
    EXPECT_FALSE(result.dismissed_because().empty());
}

// All threads share the worker. If one file breaks it, the other threads lose their files too.
TEST_F(BrokenWorker, DoesNotSayAnythingAboutTheOtherFiles)
{
    for (int i = 0; i < 300; ++i) {
        write(std::to_wstring(i) + L".txt", i % 60 == 0 ? "crash now" : "harmless");
    }
    ice::platform::FileWalker files(folder());
    std::map<std::wstring, ScanResult> results;
    scan_files(files, knowledge_, workers(), 8,
               [&results](const ice::platform::FoundFile& file, const ScanResult& result) {
                   results.emplace(file.path.stem().wstring(), result);
               });

    ASSERT_EQ(results.size(), 300U);
    for (const auto& [name, result] : results) {
        if (std::stoi(name) % 60 == 0) {
            expect_that_it_broke_the_worker(result, ice::platform::to_utf8(name));
        } else {
            EXPECT_EQ(result.verdict(), Verdict::clean) << ice::platform::to_utf8(name);
        }
    }
}

// One thread can wait for its turn while the others keep the worker busy.
TEST_F(BrokenWorker, IsNotOneThatIsBusyWithOtherFiles)
{
    settings_.longest_silence = 1s;
    const std::filesystem::path harmless = write(L"harmless.txt", "harmless");
    ScanWorkers& all = workers();
    std::jthread others([&](const std::stop_token& stop) {
        FileScanner scanner(knowledge_, all);
        while (!stop.stop_requested()) {
            EXPECT_EQ(scanner.scan(harmless).verdict(), Verdict::clean);
        }
    });

    EXPECT_EQ(scan(write(L"a.txt", "take three seconds")).verdict(), Verdict::clean);
}

TEST_F(BrokenWorker, IsReplacedInTheMiddleOfALargeFile)
{
    std::string text = "crash in the middle";
    text.resize(20 * 1024 * 1024 + 1, '.');
    const std::filesystem::path path = write(L"large.bin", text);

    FileScanner scanner(knowledge_, workers());
    scanner.start(path);
    int steps = 1;
    std::optional<ScanResult> result;
    for (; !result && steps < 100; ++steps) {
        result = scanner.go_on();
    }
    ASSERT_TRUE(result.has_value());
    expect_that_it_broke_the_worker(*result, "large.bin");
    EXPECT_GT(steps, 5); // it got a second chance

    // The scanner still works after that.
    scanner.start(write(L"harmless.bin", std::string(10 * 1024 * 1024, '.')));
    do {
        result = scanner.go_on();
    } while (!result);
    EXPECT_EQ(result->verdict(), Verdict::clean);
}

// The next worker doesn't know the parts that the last one has read. If it just went on, nobody
// would ever look at them.
TEST_F(BrokenWorker, DoesNotLeaveAHoleInALargeFile)
{
    const std::filesystem::path attack = write(L"attack.txt", "crash now");
    const std::filesystem::path path =
        write(L"large.bin", "the start" + std::string(30 * 1024 * 1024, '.'));

    FileScanner scanner(knowledge_, workers());
    scanner.start(path);
    std::optional<ScanResult> result = scanner.go_on();
    EXPECT_FALSE(result.has_value());
    // Both scanners have the same worker.
    expect_that_it_broke_the_worker(scan(attack), "attack.txt");
    while (!result) {
        result = scanner.go_on();
    }
    EXPECT_EQ(result->verdict(), Verdict::clean);
    EXPECT_EQ(result->sha256(), ice::platform::hash_file(path));
}

// The text for the user if there is no worker at all.
std::string reason_for_no_worker(const ice::platform::WorkerSettings& settings)
{
    ScanWorkers workers(settings);
    try {
        static_cast<void>(workers.shared());
    } catch (const NoWorker& error) {
        return error.what();
    }
    return "none";
}

TEST_F(BrokenWorker, EndsTheScanIfThereIsNoOther)
{
    settings_.program = in_folder(L"ice-worker.exe");
    std::filesystem::copy_file(obedient_worker().program, settings_.program);
    write(L"files/a.txt", "crash now");
    const std::shared_ptr<ice::platform::ScanWorker> running = workers().shared();
    ASSERT_TRUE(MoveFileW(settings_.program.c_str(), in_folder(L"moved.exe").c_str()));

    ice::platform::FileWalker files(in_folder(L"files"));
    EXPECT_THROW(scan_files(files, knowledge_, workers(), 2, [](const auto&, const auto&) {}),
                 NoWorker);
    EXPECT_NE(reason_for_no_worker(settings_).find("ice-worker.exe is missing"), std::string::npos)
        << reason_for_no_worker(settings_);
}

// Another security program could end every worker. That's not the fault of the files.
TEST_F(BrokenWorker, DoesNotMakeEveryFileSuspicious)
{
    settings_.rule_files = {{"hopeless", ""}};
    const std::filesystem::path path = write(L"a.txt", "harmless");

    EXPECT_THROW(static_cast<void>(scan(path)), NoWorker);
    FileScanner scanner(knowledge_, workers());
    scanner.start(path);
    EXPECT_FALSE(scanner.go_on().has_value());
    EXPECT_THROW(static_cast<void>(scanner.go_on()), NoWorker);
}

TEST_F(BrokenWorker, HasAReasonThatTheUserUnderstands)
{
    EXPECT_EQ(reason_for_no_worker(settings_), "none");

    // Something that isn't a worker
    settings_.program = L"C:\\Windows\\System32\\whoami.exe";
    EXPECT_NE(reason_for_no_worker(settings_).find("whoami.exe doesn't work: "), std::string::npos)
        << reason_for_no_worker(settings_);

    // A mistake in a rule
    settings_ = worker_with_rules("rule broken { condition: }");
    EXPECT_NE(reason_for_no_worker(settings_).find("test.yar"), std::string::npos)
        << reason_for_no_worker(settings_);
}

TEST_F(BrokenWorker, KnowsHowManyRulesThereAre)
{
    ice::platform::WorkerSettings settings =
        worker_with_rules("rule a { condition: true } rule b { condition: true }");
    settings.rule_files.push_back({"empty.yar", ""});
    settings.rule_files.push_back({"one.yar", "rule a { condition: true }"});
    for (const bool builtin : {false, true}) {
        settings.builtin_rules = builtin;
        ScanWorkers all(settings);
        EXPECT_EQ(all.shared()->rule_count(), (std::vector<std::uint32_t>{2, 0, 1}));
    }
}

// As soon as nobody needs the worker anymore, all of its memory is free again.
TEST_F(BrokenWorker, OnlyRunsWhileSomebodyNeedsIt)
{
    ScanWorkers& all = workers();
    std::weak_ptr<ice::platform::ScanWorker> worker;
    {
        FileScanner first(knowledge_, all);
        FileScanner second(knowledge_, all);
        const std::filesystem::path path = write(L"a.txt", "harmless");
        EXPECT_EQ(first.scan(path).verdict(), Verdict::clean);
        worker = all.shared();
        EXPECT_EQ(second.scan(path).verdict(), Verdict::clean);
        EXPECT_EQ(worker.lock(), all.shared());
    }
    EXPECT_TRUE(worker.expired());
}

} // namespace
