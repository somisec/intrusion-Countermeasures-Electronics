// SPDX-License-Identifier: GPL-3.0-or-later
#include "scan_command.h"

#include "finding.h"
#include "knowledge_options.h"
#include "progress_line.h"
#include "quarantine_command.h"
#include "remembered_files.h"
#include "wording.h"

#include "ice/knowledge.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/file_walk.h"
#include "ice/platform/parallel_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/text.h"
#include "ice/verdict.h"

#include <windows.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

struct Options {
    std::filesystem::path target;
    KnowledgeOptions knowledge;
    unsigned threads = ice::platform::default_thread_count();
    bool quarantine = false;
    bool check_all = false;
    bool show_all = false;
    bool show_errors = false;
    bool show_ignored = false;
    bool show_texts = false;
};

unsigned to_thread_count(std::wstring_view word)
{
    const std::optional<unsigned> number = to_number(word);
    if (!number || *number < 1 || *number > 256) {
        throw WrongUsage("--threads needs a number from 1 to 256");
    }
    return *number;
}

Options read_options(Arguments arguments)
{
    Options options;
    while (!arguments.empty()) {
        const std::wstring_view word = arguments.next();

        if (read_knowledge_option(word, arguments, options.knowledge)) {
            continue;
        }
        if (word == L"--threads") {
            options.threads =
                to_thread_count(arguments.value("--threads needs a number from 1 to 256"));
        } else if (word == L"--quarantine") {
            options.quarantine = true;
        } else if (word == L"--all") {
            options.check_all = true;
        } else if (word == L"--show-all") {
            options.show_all = true;
        } else if (word == L"--show-errors") {
            options.show_errors = true;
        } else if (word == L"--show-ignored") {
            options.show_ignored = true;
        } else if (word == L"--show-texts") {
            options.show_texts = true;
        } else if (word.starts_with(L"--")) {
            throw WrongUsage(std::format("there is no option {}", ice::platform::to_utf8(word)));
        } else if (options.target.empty()) {
            options.target = to_path(word);
        } else {
            throw WrongUsage("scan takes one folder or file. Put quotes around a path with spaces");
        }
    }

    if (options.target.empty()) {
        throw WrongUsage("scan needs a folder or a file");
    }
    return options;
}

void print_error(std::string_view message)
{
    print_line(stdout, std::format("error: {}", message));
}

// Everything the summary at the end needs to know.
struct Totals {
    std::uint64_t checked = 0;
    std::uint64_t checked_bytes = 0;
    std::uint64_t unchanged = 0; // clean the last time
    std::uint64_t malicious = 0;
    std::uint64_t suspicious = 0;
    std::uint64_t texts = 0;   // with commands from an attack, but they can't run
    std::uint64_t blocked = 0; // by another antivirus
    std::uint64_t ignored = 0;
    std::uint64_t unreadable = 0;
    std::uint64_t online_only = 0;
    std::uint64_t virtual_disks = 0;
    std::uint64_t archives = 0;
    std::uint64_t files_inside = 0;        // in all of these archives
    std::uint64_t incomplete_archives = 0; // ICE couldn't look into everything in there
    unsigned threads = 0;
    double seconds = 0;
};

void print_summary(const Totals& totals, const Options& options)
{
    std::string first_line =
        std::format("\nChecked {} ({}) in {:.1f} seconds with {}",
                    count(totals.checked, "file", "files"), size_text(totals.checked_bytes),
                    totals.seconds, count(totals.threads, "thread", "threads"));
    const double megabytes = static_cast<double>(totals.checked_bytes) / 1e6;
    if (totals.seconds >= 1 && megabytes >= totals.seconds) {
        first_line += std::format(", {:.0f} MB per second", megabytes / totals.seconds);
    }
    print_line(stdout, first_line + '.');
    if (totals.archives > 0) {
        print_line(stdout, std::format("ICE also looked into {}, with {} in {}.",
                                       count(totals.archives, "archive", "archives"),
                                       count(totals.files_inside, "file", "files"),
                                       totals.archives == 1 ? "it" : "them"));
    }
    if (totals.unchanged > 0) {
        print_line(stdout,
                   std::format("Another {} changed since the last scan, so ICE didn't read {} "
                               "again. Add --all to do that.",
                               count(totals.unchanged, "file hasn't", "files haven't"),
                               totals.unchanged == 1 ? "it" : "them"));
    }

    if (totals.blocked > 0) {
        const bool one = totals.blocked == 1;
        print_line(stdout,
                   std::format("Another antivirus, such as Defender, already blocks {}. ICE can't "
                               "open {}, so remove {} there.",
                               count(totals.blocked, "malicious file", "malicious files"),
                               one ? "it" : "them", one ? "it" : "them"));
    }
    if (totals.malicious == 0 && totals.suspicious == 0) {
        print_line(stdout, totals.blocked > 0 ? "Found no other known malware."
                                              : "Found no known malware.");
    } else {
        std::string found;
        if (totals.malicious > 0) {
            found = count(totals.malicious, "malicious file", "malicious files");
        }
        if (totals.suspicious > 0) {
            found += found.empty() ? "" : " and ";
            found += count(totals.suspicious, "suspicious file", "suspicious files");
        }
        const bool can_move = totals.malicious > 0 && !options.quarantine;
        print_line(stdout,
                   std::format("Found {}.{}", found,
                               can_move ? " Nothing was moved. Add --quarantine to do that." : ""));
        if (totals.suspicious > 0) {
            print_line(stdout, "Suspicious means that ICE isn't sure. It never moves those files.");
        }
        print_line(stdout, "Lists and rules can be wrong. The README explains how to check a file "
                           "before you trust it.");
    }
    if (totals.texts > 0) {
        const bool one = totals.texts == 1;
        print_line(
            stdout,
            std::format("Found commands from attacks in {}, such as {}. {} can't run by {}.{}",
                        count(totals.texts, "text", "texts"),
                        one ? "a write-up about hacking"
                            : "write-ups about hacking or saved web pages",
                        one ? "It" : "They", one ? "itself" : "themselves",
                        options.show_texts ? "" : " Add --show-texts to see more."));
    }
    if (totals.ignored > 0) {
        print_line(stdout,
                   std::format("Ignored {}. {}{}",
                               count(totals.ignored, "file with a finding", "files with a finding"),
                               totals.ignored == 1 ? "It's part of Windows, or you trust it."
                                                   : "They are part of Windows, or you trust them.",
                               options.show_ignored ? "" : " Add --show-ignored to see more."));
    }
    if (totals.unreadable > 0) {
        print_line(stdout,
                   std::format("Couldn't check {}.{}",
                               count(totals.unreadable, "file or folder", "files or folders"),
                               options.show_errors ? "" : " Add --show-errors to see why."));
    }
    if (totals.incomplete_archives > 0) {
        print_line(stdout,
                   std::format("Couldn't check everything in {}, for example because of a "
                               "password.{}",
                               count(totals.incomplete_archives, "archive", "archives"),
                               options.show_errors ? "" : " Add --show-errors to see why."));
    }
    if (totals.virtual_disks > 0) {
        print_line(stdout, std::format("Only compared the hash of {}. To check what is on {}, scan "
                                       "inside the virtual machine.",
                                       count(totals.virtual_disks, "disk of a virtual machine",
                                             "disks of virtual machines"),
                                       totals.virtual_disks == 1 ? "it" : "them"));
    }
    if (totals.online_only > 0) {
        print_line(stdout, std::format("Skipped {} that exist only in the cloud, because reading "
                                       "them would download them.",
                                       count(totals.online_only, "file", "files")));
    }
}

} // namespace

ExitCode scan_command(Arguments arguments)
{
    const Options options = read_options(std::move(arguments));
    const auto tell = [](const std::string& message) { print_line(stdout, message); };

    // The scan can use every processor core. This lets other programs go first,
    // so the PC stays pleasant to use in the meantime. The worker inherits it.
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);

    ice::Knowledge knowledge = load_knowledge(options.knowledge, tell);
    knowledge.trusted = trusted_files().read();
    ice::platform::ScanWorkers workers(to_worker_settings(options.knowledge, tell));
    // As long as this is here, the worker doesn't end.
    const std::shared_ptr<ice::platform::ScanWorker> worker = start_worker(workers, tell);

    const Clock::time_point start = Clock::now();
    ice::platform::FileWalker files(options.target);
    // If somebody asks about a single file, ICE always reads it, and never leaves anything out.
    const bool is_one_file = !std::filesystem::is_directory(options.target);
    const bool check_all = options.check_all || is_one_file;
    const bool show_texts = options.show_texts || is_one_file;
    RememberedFiles remembered(workers.settings(), knowledge, options.target, check_all);
    ProgressLine progress;
    Totals totals;
    std::vector<Finding> findings;

    // scan_files calls this for one file at a time, so it can simply count.
    const auto on_result = [&](const ice::platform::FoundFile& file,
                               const ice::ScanResult& result) {
        if (result.rules_left_out()) {
            ++totals.virtual_disks;
        }
        if (result.files_inside()) {
            ++totals.archives;
            totals.files_inside += *result.files_inside();
        }
        const bool incomplete = !result.gaps().empty();
        if (incomplete) {
            ++totals.incomplete_archives;
        }
        if (result.unchanged()) {
            ++totals.unchanged;
            if (incomplete && options.show_errors) {
                progress.clear();
                print_line(stdout, describe(file.path, result));
            }
        } else if (result.verdict() == ice::Verdict::error) {
            ++totals.unreadable;
            if (options.show_errors) {
                progress.clear();
                print_error(result.reasons().front().detail);
            }
        } else if (is_blocked(result)) {
            ++totals.blocked;
            progress.clear();
            print_line(stdout, describe(file.path, result));
        } else {
            ++totals.checked;
            totals.checked_bytes += file.size;
            const bool clean = result.verdict() == ice::Verdict::clean;
            const bool ignored = !result.dismissed_because().empty();
            const bool text = !clean && ice::platform::is_only_a_text(file.path, result);
            if ((!clean && (!text || show_texts)) || options.show_all ||
                (ignored && options.show_ignored) || (incomplete && options.show_errors)) {
                progress.clear();
                print_line(stdout, describe(file.path, result));
            }
            if (ignored) {
                ++totals.ignored;
            } else if (text) {
                ++totals.texts;
            } else if (!clean) {
                const bool malicious = result.verdict() == ice::Verdict::malicious;
                ++(malicious ? totals.malicious : totals.suspicious);
                if (options.quarantine && malicious) {
                    findings.push_back(to_finding(file.path, result));
                }
            }
        }
        progress.show(totals.checked + totals.unchanged);
    };
    ice::platform::scan_files(files, knowledge, workers, options.threads, on_result,
                              remembered.files());
    progress.clear();
    remembered.save();

    if (options.show_errors) {
        for (const std::string& message : files.unreadable_folders()) {
            print_error(message);
        }
    }
    totals.unreadable += files.unreadable_folders().size();
    totals.online_only = files.online_only_files();
    totals.threads = options.threads;
    totals.seconds = std::chrono::duration<double>(Clock::now() - start).count();
    print_summary(totals, options);
    if (remembered.started_from_nothing()) {
        print_line(stdout, "ICE remembers the clean files. The next scan only reads what is new "
                           "or has changed, so it's much faster.");
    }
    if (!check_all && remembered.needs_count_of_changes()) {
        print_line(stdout, "ICE can't remember the clean files on this drive, because Windows "
                           "doesn't count the changes there. The README explains how to turn "
                           "that on.");
    }
    offer_quarantine(findings);

    if (totals.malicious > 0 || totals.suspicious > 0 || totals.texts > 0 || totals.blocked > 0) {
        return ExitCode::malware_found;
    }
    return totals.unreadable > 0 || totals.incomplete_archives > 0 ? ExitCode::incomplete
                                                                   : ExitCode::ok;
}
