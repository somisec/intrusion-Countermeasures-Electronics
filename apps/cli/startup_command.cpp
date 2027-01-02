// SPDX-License-Identifier: GPL-3.0-or-later
#include "startup_command.h"

#include "knowledge_options.h"
#include "progress_line.h"
#include "startup_text.h"
#include "wording.h"

#include "ice/knowledge.h"
#include "ice/platform/background.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/parallel_scan.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/startup.h"
#include "ice/platform/text.h"
#include "ice/verdict.h"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace {

using ice::platform::FileDetails;
using ice::platform::StartupEntry;
using Clock = std::chrono::steady_clock;

struct Options {
    KnowledgeOptions knowledge;
    ListOptions list;
};

Options read_options(Arguments arguments)
{
    Options options;
    while (!arguments.empty()) {
        const std::wstring_view word = arguments.next();
        if (read_knowledge_option(word, arguments, options.knowledge)) {
            continue;
        }
        if (word == L"--show-all") {
            options.list.show_all = true;
        } else if (word == L"--show-places") {
            options.list.show_places = true;
        } else {
            throw WrongUsage(std::format("startup doesn't know {}", ice::platform::to_utf8(word)));
        }
    }
    return options;
}

// Checks every file once, no matter how many entries start it.
class FileChecks {
public:
    FileChecks(const ice::Knowledge& knowledge, ice::platform::ScanWorkers& workers)
        : knowledge_(knowledge), workers_(workers)
    {
    }

    // Checks the files of these entries that are new.
    void check(const std::vector<CheckedEntry>& entries)
    {
        std::vector<std::filesystem::path> files;
        for (const CheckedEntry& checked : entries) {
            for (const std::filesystem::path& file : checked.entry.files) {
                if (details_.try_emplace(file).second) {
                    files.push_back(file);
                }
            }
        }
        std::vector<FileDetails> answers = ice::platform::inspect_files(
            files, knowledge_, workers_, ice::platform::default_thread_count(),
            [this] { progress_.show(++count_); });
        progress_.clear();
        for (std::size_t i = 0; i < files.size(); ++i) {
            if (!ice::platform::is_kept_by_windows(files[i])) {
                answers[i].signature.is_windows = false;
            }
            add_fake_name(files[i], answers[i]);
            details_[files[i]] = std::move(answers[i]);
        }
    }

    [[nodiscard]] const std::map<std::filesystem::path, FileDetails>& all() const noexcept
    {
        return details_;
    }

private:
    static void add_fake_name(const std::filesystem::path& file, FileDetails& details)
    {
        const std::string explanation = ice::platform::fake_name_of(file);
        if (!explanation.empty() && !details.signature.is_windows && details.result.sha256() &&
            details.result.dismissed_because().empty()) {
            details.result.add({ice::Verdict::suspicious, "name", explanation});
        }
    }

    const ice::Knowledge& knowledge_;
    ice::platform::ScanWorkers& workers_;
    std::map<std::filesystem::path, FileDetails> details_; // they never move in here
    std::uint64_t count_ = 0;
    ProgressLine progress_;
};

// Checks all files of these entries. For a shortcut, the files behind it matter as well.
void check_files(std::vector<CheckedEntry>& entries, FileChecks& checks)
{
    // A shortcut can lead to another one. Nobody needs more of them in a row, and two shortcuts can
    // even lead to each other.
    constexpr int most_in_a_row = 5;
    std::vector<std::size_t> done(entries.size()); // how many files of every entry
    for (int i = 0; i <= most_in_a_row; ++i) {
        checks.check(entries);
        for (std::size_t entry = 0; entry < entries.size() && i < most_in_a_row; ++entry) {
            StartupEntry& to_follow = entries[entry].entry;
            const std::size_t count = to_follow.files.size();
            for (std::size_t& file = done[entry]; file < count; ++file) {
                if (const auto& shortcut = checks.all().at(to_follow.files[file]).shortcut) {
                    ice::platform::follow(*shortcut, to_follow);
                }
            }
        }
    }
}

// A command can be everything that there is of malware. So the rules look at commands as well, also
// at those that come from a shortcut.
void check_commands(std::vector<CheckedEntry>& entries, const ice::Knowledge& knowledge,
                    ice::platform::ScanWorkers& workers)
{
    ice::platform::FileScanner scanner(knowledge, workers);
    for (CheckedEntry& checked : entries) {
        for (ice::RuleInfo& rule : scanner.check_text(checked.entry.command)) {
            checked.entry.tricks.push_back(std::move(rule));
        }
    }
}

struct Findings {
    std::size_t entries = 0;
    std::size_t files = 0;
    std::vector<std::string> unreadable; // why ICE couldn't check a file
};

Findings print_findings(const std::vector<CheckedEntry>& entries, const FileChecks& checks)
{
    Findings findings;
    for (const CheckedEntry& checked : entries) {
        if (const std::string text = describe_tricks(checked.entry); !text.empty()) {
            ++findings.entries;
            print_line(stdout, text + '\n');
        }
    }
    for (const auto& [file, details] : checks.all()) {
        const ice::Verdict verdict = details.result.verdict();
        if (verdict == ice::Verdict::error) {
            findings.unreadable.push_back(details.result.reasons().front().detail);
        }
        if (verdict == ice::Verdict::error || verdict == ice::Verdict::clean) {
            continue;
        }
        ++findings.files;
        std::string text = describe(file, details.result);
        for (const CheckedEntry& checked : entries) {
            if (std::ranges::find(checked.entry.files, file) != checked.entry.files.end()) {
                text += '\n' + who_starts(checked.entry);
            }
        }
        print_line(stdout, text + '\n');
    }
    return findings;
}

// "a, b and c"
std::string join(const std::vector<std::string>& parts)
{
    std::string text;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        text += (i == 0 ? "" : i + 1 < parts.size() ? ", " : " and ") + parts[i];
    }
    return text;
}

void print_left_out(const LeftOut& left_out)
{
    std::vector<std::string> parts;
    const auto add = [&parts](std::size_t number, std::string_view one, std::string_view many) {
        if (number > 0) {
            parts.push_back(count(number, one, many));
        }
    };
    add(left_out.windows, "that belongs to Windows", "that belong to Windows");
    add(left_out.drivers, "driver with a genuine signature", "drivers with a genuine signature");
    add(left_out.turned_off, "that is turned off", "that are turned off");
    add(left_out.missing, "without a file behind it", "without a file behind them");
    if (!parts.empty()) {
        print_line(stdout, std::format("The list leaves out {}. Add --show-all to see everything.",
                                       join(parts)));
    }
}

// Says what ICE couldn't check. Gives false if there was nothing.
bool print_problems(const std::vector<std::string>& files, const std::vector<std::string>& places,
                    bool show_all)
{
    for (const auto& [problems, one, many] :
         {std::tuple(&files, "file", "files"), std::tuple(&places, "place", "places")}) {
        if (!problems->empty()) {
            print_line(stdout,
                       std::format("Couldn't check {}.{}", count(problems->size(), one, many),
                                   show_all ? "" : " Add --show-all to see why."));
        }
        for (const std::string& problem : show_all ? *problems : std::vector<std::string>()) {
            print_line(stdout, "    " + problem);
        }
    }
    const bool sees_everything = ice::platform::has_all_rights();
    if (!sees_everything) {
        print_line(stdout, "Windows only shows all scheduled tasks to administrators. For the "
                           "whole list, open PowerShell as administrator and do this again.");
    }
    return !files.empty() || !places.empty() || !sees_everything;
}

} // namespace

ExitCode startup_command(Arguments arguments)
{
    const Options options = read_options(std::move(arguments));
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS); // the same as for a scan
    const auto tell = [](const std::string& message) { print_line(stdout, message); };

    ice::Knowledge knowledge = load_knowledge(options.knowledge, tell);
    knowledge.trusted = trusted_files().read();
    ice::platform::ScanWorkers workers(to_worker_settings(options.knowledge, tell));
    // As long as this is here, the worker doesn't end.
    const std::shared_ptr<ice::platform::ScanWorker> worker = start_worker(workers, tell);

    tell("Looking for everything that Windows starts by itself, and checking it.\n");
    const Clock::time_point start = Clock::now();
    ice::platform::StartupList list = ice::platform::find_startup_entries();
    std::vector<CheckedEntry> entries;
    for (StartupEntry& entry : list.entries) {
        entries.push_back({std::move(entry), {}});
    }
    FileChecks checks(knowledge, workers);
    check_files(entries, checks);
    check_commands(entries, knowledge, workers);
    for (CheckedEntry& checked : entries) {
        for (const std::filesystem::path& file : checked.entry.files) {
            checked.details.push_back(&checks.all().at(file));
        }
    }

    LeftOut left_out;
    const std::string text = startup_list(entries, options.list, left_out);
    print_line(stdout,
               text.empty() ? "Everything that starts by itself belongs to Windows.\n" : text);
    const Findings findings = print_findings(entries, checks);

    const double seconds = std::chrono::duration<double>(Clock::now() - start).count();
    print_line(stdout, std::format("Checked {} and {} behind them in {:.1f} seconds.",
                                   count(entries.size(), "entry", "entries"),
                                   count(checks.all().size(), "file", "files"), seconds));
    if (!options.list.show_all) {
        print_left_out(left_out);
    }
    const bool has_problems =
        print_problems(findings.unreadable, list.unreadable, options.list.show_all);
    if (findings.entries + findings.files == 0) {
        print_line(stdout, "Found nothing suspicious.");
        return has_problems ? ExitCode::incomplete : ExitCode::ok;
    }
    std::vector<std::string> found;
    if (findings.entries > 0) {
        found.push_back(count(findings.entries, "suspicious entry", "suspicious entries"));
    }
    if (findings.files > 0) {
        found.push_back(count(findings.files, "file with a finding", "files with a finding"));
    }
    print_line(stdout,
               std::format("Found {}. ICE doesn't change anything here. The README explains "
                           "how to turn something off.",
                           join(found)));
    return ExitCode::malware_found;
}
