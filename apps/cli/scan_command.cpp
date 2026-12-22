// SPDX-License-Identifier: GPL-3.0-or-later
#include "scan_command.h"

#include "quarantine_command.h"
#include "trust_command.h"

#include "ice/builtin_rules.h"
#include "ice/hash_list.h"
#include "ice/knowledge.h"
#include "ice/platform/file_walk.h"
#include "ice/platform/parallel_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "ice/rule_engine.h"
#include "ice/verdict.h"

#include <windows.h>

#include <io.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

constexpr std::uintmax_t largest_rule_file = 16 * 1024 * 1024;

struct Options {
    std::filesystem::path target;
    std::vector<std::filesystem::path> hash_files;
    std::vector<std::filesystem::path> rule_files;
    bool builtin_rules = true;
    ice::Engine engine = ice::default_engine;
    unsigned threads = ice::platform::default_thread_count();
    bool quarantine = false;
    bool show_errors = false;
    bool show_ignored = false;
};

// PowerShell likes to end a folder with \ and Windows reads \" as a quote that
// belongs to the path. So "C:\My files\" reaches us as C:\My files"
std::filesystem::path to_path(std::wstring_view argument)
{
    if (argument.ends_with(L'"')) {
        argument.remove_suffix(1);
    }
    if (argument.find(L'"') != std::wstring_view::npos) {
        throw WrongUsage("leave out the \\ at the end of the folder and try again");
    }
    return argument;
}

unsigned to_thread_count(std::wstring_view argument)
{
    const std::optional<unsigned> number = to_number(argument);
    if (!number || *number < 1 || *number > 256) {
        throw WrongUsage("--threads needs a number from 1 to 256");
    }
    return *number;
}

ice::Engine to_engine(std::wstring_view argument)
{
    if (argument == L"ice") {
        return ice::Engine::ice;
    }
    if (argument == L"yara-x") {
        return ice::Engine::yara_x;
    }
    throw WrongUsage("--engine needs a name: ice or yara-x");
}

Options read_options(std::span<wchar_t*> args)
{
    Options options;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::wstring_view argument = args[i];

        if (argument == L"--hashes" || argument == L"--rules") {
            ++i; // the next argument is the file
            if (i == args.size()) {
                throw WrongUsage(std::format("{} needs a file", ice::platform::to_utf8(argument)));
            }
            (argument == L"--hashes" ? options.hash_files : options.rule_files)
                .push_back(to_path(args[i]));
        } else if (argument == L"--no-builtin-rules") {
            options.builtin_rules = false;
        } else if (argument == L"--engine") {
            ++i; // the next argument is its name
            options.engine = to_engine(i < args.size() ? args[i] : L"");
        } else if (argument == L"--threads") {
            ++i; // the next argument is the number
            options.threads = to_thread_count(i < args.size() ? args[i] : L"");
        } else if (argument == L"--quarantine") {
            options.quarantine = true;
        } else if (argument == L"--show-errors") {
            options.show_errors = true;
        } else if (argument == L"--show-ignored") {
            options.show_ignored = true;
        } else if (argument.starts_with(L"--")) {
            throw WrongUsage(
                std::format("there is no option {}", ice::platform::to_utf8(argument)));
        } else if (options.target.empty()) {
            options.target = to_path(argument);
        } else {
            throw WrongUsage("scan takes one folder or file. Put quotes around a path with spaces");
        }
    }

    if (options.target.empty()) {
        throw WrongUsage("scan needs a folder or a file");
    }
    return options;
}

std::vector<ice::HashList> load_hash_lists(const std::vector<std::filesystem::path>& files)
{
    std::vector<ice::HashList> lists;
    lists.push_back(ice::eicar_test_list());

    for (const std::filesystem::path& file : files) {
        std::ifstream input(file, std::ios::binary);
        if (!input) {
            throw std::runtime_error(
                std::format("can't open the hash list {}", ice::platform::to_display(file)));
        }
        const ice::HashList& list = lists.emplace_back(
            ice::read_hash_list(input, ice::platform::to_display(file.filename())));
        print_line(stdout, std::format("Loaded {} from {}.", count(list.size(), "hash", "hashes"),
                                       list.name()));
    }
    return lists;
}

std::unique_ptr<const ice::RuleEngine> load_rules(const Options& options)
{
    std::vector<ice::RuleFile> files;
    if (options.builtin_rules) {
        files = ice::builtin_rules(options.engine);
        if (ice::has_yara_x && options.engine == ice::Engine::ice) {
            print_line(stdout, "ICE's own engine leaves out the built-in rules that need YARA-X.");
        }
    }
    const std::size_t builtin = files.size();
    for (const std::filesystem::path& path : options.rule_files) {
        // Reading a huge file by mistake would fill the memory.
        std::error_code error;
        const std::uintmax_t size = std::filesystem::file_size(path, error);
        std::ifstream file(path, std::ios::binary);
        if (error || !file) {
            throw std::runtime_error(
                std::format("can't open the rules in {}", ice::platform::to_display(path)));
        }
        if (size > largest_rule_file) {
            throw std::runtime_error(std::format("{} is too large for a file with rules",
                                                 ice::platform::to_display(path)));
        }
        files.push_back({ice::platform::to_display(path.filename()),
                         {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()}});
    }

    std::unique_ptr<const ice::RuleEngine> engine = ice::load_rules(files, options.engine);
    for (std::size_t i = builtin; i < files.size(); ++i) {
        const auto rules = std::ranges::count(engine->rules(), i, &ice::RuleInfo::file);
        print_line(stdout, std::format("Loaded {} from {}.",
                                       count(static_cast<std::uint64_t>(rules), "rule", "rules"),
                                       files[i].name));
    }
    return engine;
}

// Shows how far the scan is, on one line that keeps changing. It stays quiet
// when the output goes to a file instead of a window.
class ProgressLine {
public:
    void show(std::uint64_t files)
    {
        const Clock::time_point now = Clock::now();
        if (!in_window_ || now < next_update_) {
            return;
        }
        next_update_ = now + std::chrono::milliseconds(200);
        const std::string text = std::format("\rChecked {} files so far", with_commas(files));
        std::fwrite(text.data(), 1, text.size(), stderr);
        visible_ = true;
    }

    // Wipes the line, so other text can take its place.
    void clear()
    {
        if (visible_) {
            const std::string blanks = '\r' + std::string(50, ' ') + '\r';
            std::fwrite(blanks.data(), 1, blanks.size(), stderr);
            visible_ = false;
        }
    }

private:
    bool in_window_ = _isatty(_fileno(stderr)) != 0;
    bool visible_ = false;
    Clock::time_point next_update_{};
};

std::string size_text(std::uint64_t bytes)
{
    const double number = static_cast<double>(bytes);
    if (number >= 1e9) {
        return std::format("{:.1f} GB", number / 1e9);
    }
    if (number >= 1e6) {
        return std::format("{:.1f} MB", number / 1e6);
    }
    if (number >= 1e3) {
        return std::format("{:.1f} KB", number / 1e3);
    }
    return count(bytes, "byte", "bytes");
}

void print_error(std::string_view message)
{
    print_line(stdout, std::format("error: {}", message));
}

void print_finding(const ice::platform::FoundFile& file, const ice::ScanResult& result)
{
    const bool ignored = !result.dismissed_because().empty();
    print_line(stdout, std::format("{}: {}", ignored ? "ignored" : ice::to_string(result.verdict()),
                                   ice::platform::to_display(file.path)));
    for (const ice::Reason& reason : result.reasons()) {
        print_line(stdout, std::format("    {}: {}", reason.source, reason.detail));
    }
    if (ignored) {
        print_line(stdout, std::format("    but {}", result.dismissed_because()));
    }
}

// Everything the summary at the end needs to know.
struct Totals {
    std::uint64_t checked = 0;
    std::uint64_t checked_bytes = 0;
    std::uint64_t malicious = 0;
    std::uint64_t suspicious = 0;
    std::uint64_t ignored = 0;
    std::uint64_t unreadable = 0;
    std::uint64_t online_only = 0;
    std::uint64_t too_large = 0; // for the rules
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

    if (totals.malicious == 0 && totals.suspicious == 0) {
        print_line(stdout, "Found no known malware.");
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
    if (totals.too_large > 0) {
        print_line(stdout, std::format("Only compared the hash of {}, because rules don't look at "
                                       "files over {} MB.",
                                       count(totals.too_large, "file", "files"),
                                       ice::largest_file_for_rules / (1024 * 1024)));
    }
    if (totals.online_only > 0) {
        print_line(stdout, std::format("Skipped {} that exist only in the cloud, because reading "
                                       "them would download them.",
                                       count(totals.online_only, "file", "files")));
    }
}

} // namespace

ExitCode scan_command(std::span<wchar_t*> args)
{
    const Options options = read_options(args);
    const ice::Knowledge knowledge{load_hash_lists(options.hash_files), trusted_files().read(),
                                   load_rules(options)};
    if (options.hash_files.empty()) {
        print_line(stdout, "ICE finds much more with a list of known malware. Add one with "
                           "--hashes.");
    }

    // The scan can use every processor core. This lets other programs go first,
    // so the PC stays pleasant to use in the meantime.
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);

    const Clock::time_point start = Clock::now();
    ice::platform::FileWalker files(options.target);
    ProgressLine progress;
    Totals totals;
    std::vector<Finding> findings;

    // scan_files calls this for one file at a time, so it can simply count.
    const auto on_result = [&](const ice::platform::FoundFile& file,
                               const ice::ScanResult& result) {
        if (result.verdict() == ice::Verdict::error) {
            ++totals.unreadable;
            if (options.show_errors) {
                progress.clear();
                print_error(result.reasons().front().detail);
            }
        } else {
            ++totals.checked;
            totals.checked_bytes += file.size;
            if (file.size > ice::largest_file_for_rules && !knowledge.rules->rules().empty()) {
                ++totals.too_large;
            }
            if (result.verdict() != ice::Verdict::clean) {
                const bool malicious = result.verdict() == ice::Verdict::malicious;
                ++(malicious ? totals.malicious : totals.suspicious);
                progress.clear();
                print_finding(file, result);
                if (options.quarantine && malicious && result.sha256()) {
                    const auto reason = std::ranges::find(result.reasons(), result.verdict(),
                                                          &ice::Reason::verdict);
                    findings.push_back({file.path, *result.sha256(), reason->detail});
                }
            } else if (!result.dismissed_because().empty()) {
                ++totals.ignored;
                if (options.show_ignored) {
                    progress.clear();
                    print_finding(file, result);
                }
            }
        }
        progress.show(totals.checked);
    };
    ice::platform::scan_files(files, knowledge, options.threads, on_result);
    progress.clear();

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
    offer_quarantine(findings);

    if (totals.malicious > 0 || totals.suspicious > 0) {
        return ExitCode::malware_found;
    }
    return totals.unreadable > 0 ? ExitCode::incomplete : ExitCode::ok;
}
