// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/parallel_scan.h"

#include "ice/platform/file_hash.h"
#include "temp_folder.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <atomic>
#include <filesystem>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using ice::ScanResult;
using ice::Verdict;
using ice::platform::FileWalker;
using ice::platform::FoundFile;
using ice::platform::scan_files;

class ScanFiles : public TempFolder {
protected:
    ScanFiles()
    {
        for (int i = 0; i < 300; ++i) {
            const std::wstring name = std::to_wstring(i % 7) + L"/" + std::to_wstring(i) + L".txt";
            write(name, i % 100 == 0 ? "bad" : "good");
        }
        knowledge_.malware.emplace_back(
            "test list",
            std::vector{ice::start_of(ice::platform::hash_file(in_folder(L"0/0.txt")))});
    }

    // How often each file was reported, and with which verdict.
    struct Report {
        std::map<std::wstring, int> times_seen;
        int malicious = 0;
    };

    [[nodiscard]] Report scan_with(unsigned threads)
    {
        Report report;
        FileWalker files(folder());
        scan_files(files, knowledge_, workers_, threads,
                   [&](const FoundFile& file, const ScanResult& result) {
                       ++report.times_seen[file.path.wstring()];
                       report.malicious += result.verdict() == Verdict::malicious ? 1 : 0;
                   });
        return report;
    }

    ice::Knowledge knowledge_;
    ice::platform::ScanWorkers workers_{worker_with_rules()};
};

TEST_F(ScanFiles, ReportsEveryFileExactlyOnce)
{
    for (const unsigned threads : {1U, 2U, 8U}) {
        const Report report = scan_with(threads);

        EXPECT_EQ(report.times_seen.size(), 300U) << "with " << threads << " threads";
        EXPECT_EQ(report.malicious, 3) << "with " << threads << " threads";
        for (const auto& [name, times] : report.times_seen) {
            EXPECT_EQ(times, 1);
        }
    }
}

TEST_F(ScanFiles, ReportsOneFileAtATime)
{
    std::atomic<int> busy = 0;
    std::atomic<bool> overlapped = false;
    FileWalker files(folder());
    scan_files(files, knowledge_, workers_, 8, [&](const FoundFile&, const ScanResult&) {
        if (++busy > 1) {
            overlapped = true;
        }
        // Stay here for a moment, so a second thread would get the chance to come in.
        for (int i = 0; i < 100; ++i) {
            std::this_thread::yield();
        }
        --busy;
    });

    EXPECT_FALSE(overlapped);
}

// An error in a thread must reach the caller, and the scan must still end.
TEST_F(ScanFiles, InspectsAListOfFiles)
{
    std::vector<std::filesystem::path> files;
    for (int i = 0; i < 100; ++i) {
        files.push_back(in_folder(std::to_wstring(i % 7) + L"/" + std::to_wstring(i) + L".txt"));
    }
    files.push_back(in_folder(L"no such file"));
    for (const unsigned threads : {1U, 8U}) {
        int count = 0;
        const auto answers = ice::platform::inspect_files(files, knowledge_, workers_, threads,
                                                          [&count] { ++count; });
        EXPECT_EQ(count, 101);
        ASSERT_EQ(answers.size(), 101U);
        EXPECT_EQ(answers[0].result.verdict(), Verdict::malicious);
        EXPECT_EQ(answers[99].result.verdict(), Verdict::clean);
        EXPECT_EQ(answers[100].result.verdict(), Verdict::error);
    }
    EXPECT_TRUE(ice::platform::inspect_files({}, knowledge_, workers_, 8, [] {}).empty());
}

TEST_F(ScanFiles, PassesOnAnException)
{
    for (const unsigned threads : {1U, 8U}) {
        FileWalker files(folder());
        const auto fail = [](const FoundFile&, const ScanResult&) {
            throw std::runtime_error("disk full");
        };

        EXPECT_THROW(scan_files(files, knowledge_, workers_, threads, fail), std::runtime_error);
    }
}

} // namespace
