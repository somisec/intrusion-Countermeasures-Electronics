// SPDX-License-Identifier: GPL-3.0-or-later
#include "scan_command.h"

#include "quarantine_command.h"
#include "trust_command.h"

#include "ice/hash_list.h"
#include "ice/platform/file_walk.h"
#include "ice/platform/parallel_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "ice/verdict.h"

#include <windows.h>

#include <io.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

struct Options {
    std::filesystem::path target;
    std::vector<std::filesystem::path> hash_files;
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

Options read_options(std::span<wchar_t*> args)
{
    Options options;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::wstring_view argument = args[i];

        if (argument == L"--hashes") {
            ++i; // the next argument is the file
            if (i == args.size()) {
                throw WrongUsage("--hashes needs a file");
            }
            options.hash_files.push_back(to_path(args[i]));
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
    std::uint64_t ignored = 0;
    std::uint64_t unreadable = 0;
    std::uint64_t online_only = 0;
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

    if (totals.malicious > 0) {
        print_line(stdout, std::format("Found {}.{}",
                                       count(totals.malicious, "malicious file", "malicious files"),
                                       options.quarantine
                                           ? ""
                                           : " Nothing was moved. Add --quarantine to do that."));
        print_line(stdout, "A list can be wrong. The README explains how to check a file before "
                           "you trust it.");
    } else {
        print_line(stdout, "Found no known malware.");
    }
    if (totals.ignored > 0) {
        print_line(stdout,
                   std::format("Ignored {} on a list. {}{}",
                               count(totals.ignored, "file that is", "files that are"),
                               totals.ignored == 1 ? "It's part of Windows, or you trust it."
                                                   : "They are part of Windows, or you trust them.",
                               options.show_ignored ? "" : " Add --show-ignored to see more."));
    }
    if (totals.unreadable > 0) {
        print_line(stdout,
                   std::format("Couldn't read {}.{}",
                               count(totals.unreadable, "file or folder", "files or folders"),
                               options.show_errors ? "" : " Add --show-errors to see why."));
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
    const ice::KnownFiles known{load_hash_lists(options.hash_files), trusted_files().read()};
    if (options.hash_files.empty()) {
        print_line(stdout, "Only looking for the EICAR test file. Add a list of known malware with "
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
            if (result.verdict() != ice::Verdict::clean) {
                ++totals.malicious;
                progress.clear();
                print_finding(file, result);
                if (options.quarantine && result.sha256()) {
                    findings.push_back(
                        {file.path, *result.sha256(), result.reasons().front().detail});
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
    ice::platform::scan_files(files, known, options.threads, on_result);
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

    if (totals.malicious > 0) {
        return ExitCode::malware_found;
    }
    return totals.unreadable > 0 ? ExitCode::incomplete : ExitCode::ok;
}
