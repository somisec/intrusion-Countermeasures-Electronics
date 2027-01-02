// SPDX-License-Identifier: GPL-3.0-or-later
#include "watch_command.h"

#include "finding.h"
#include "finding_filter.h"
#include "knowledge_options.h"
#include "programs_command.h"
#include "scripts_command.h"
#include "watch_options.h"
#include "wording.h"

#include "ice/knowledge.h"
#include "ice/platform/background.h"
#include "ice/platform/live_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/text.h"
#include "ice/verdict.h"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <format>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

using ice::platform::to_display;

namespace {

// Everything shows up at once, also when the output goes to a file.
void show(const std::string& text)
{
    print_line(stdout, text);
    std::fflush(stdout);
}

// Reads the options that both commands share. `read_more` gets the others, and gives
// false for one that doesn't exist.
template <typename ReadMore>
WatchOptions read_options(Arguments& arguments, const ReadMore& read_more)
{
    WatchOptions options;
    while (!arguments.empty()) {
        const std::wstring word = arguments.next();
        if (!read_more(word) && !read_watch_option(word, arguments, options)) {
            throw WrongUsage(std::format("there is no option {}", ice::platform::to_utf8(word)));
        }
    }
    for (const std::filesystem::path& folder : options.folders) {
        std::error_code ignored; // either it's a folder, or it's not possible to watch it
        if (!std::filesystem::is_directory(folder, ignored)) {
            throw std::runtime_error(std::format("there is no folder {}", to_display(folder)));
        }
    }
    return options;
}

std::string list_of_folders(const WatchOptions& options)
{
    std::string list;
    for (const std::filesystem::path& folder : folders_to_watch(options)) {
        list += std::format("\n  {}", to_display(std::filesystem::absolute(folder)));
    }
    return list;
}

// Windows calls on_ctrl_c from another thread, and it can only use global variables.
std::atomic<bool> stopped = false;

BOOL WINAPI on_ctrl_c(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) {
        return FALSE;
    }
    stopped = true;
    stopped.notify_all();
    return TRUE;
}

} // namespace

ExitCode watch_command(Arguments arguments)
{
    bool show_all = false;
    const WatchOptions options = read_options(arguments, [&show_all](std::wstring_view word) {
        const bool found = word == L"--show-all";
        show_all = show_all || found;
        return found;
    });
    const ice::Knowledge knowledge = load_knowledge(options.knowledge, show);
    ice::platform::ScanWorkers workers(to_worker_settings(options.knowledge, show));
    static_cast<void>(start_worker(workers, show)); // a mistake in a rule should show up now

    FindingFilter filter(trusted_files());
    std::uint64_t checked = 0;
    std::uint64_t found = 0;
    // LiveScan never calls these two at the same time.
    const auto on_result = [&](const std::filesystem::path& path, const ice::ScanResult& result) {
        if (result.verdict() != ice::Verdict::error && !is_blocked(result)) {
            ++checked;
        }
        const bool news = filter.is_news(path, result);
        if (news) {
            ++found;
        }
        if (news || show_all) {
            show(describe(path, result));
        }
    };
    const auto on_problem = [](const std::string& message) {
        show(std::format("error: {}", message));
    };

    SetConsoleCtrlHandler(on_ctrl_c, TRUE);
    {
        const ice::platform::LiveScan live_scan(folders_to_watch(options), knowledge, workers,
                                                on_result, on_problem, {});
        show(std::format("Every new or changed file gets checked in:{}\nPress Ctrl+C to stop.",
                         list_of_folders(options)));
        stopped.wait(false);
    }
    show(
        std::format("\nChecked {} and {}.", count(checked, "file", "files"),
                    found == 0 ? "found nothing" : std::format("reported {}", with_commas(found))));
    return found > 0 ? ExitCode::malware_found : ExitCode::ok;
}

ExitCode start_command(Arguments arguments)
{
    const WatchOptions options = read_options(arguments, [](std::wstring_view) { return false; });

    // ICE looks into files in a sandbox. But if one of them ever gets out of there, it
    // shouldn't have any power over the whole PC.
    if (ice::platform::runs_as_administrator()) {
        throw std::runtime_error("ICE needs no special rights in the background. Start it from a "
                                 "normal window, and not as administrator");
    }
    const std::filesystem::path program =
        ice::platform::path_of_this_program().parent_path() / L"ice-watch.exe";
    std::error_code ignored;
    if (!std::filesystem::exists(program, ignored)) {
        throw std::runtime_error(std::format("{} is missing", to_display(program)));
    }

    // A mistake in the options should show up here, and not when the user signs in.
    static_cast<void>(load_knowledge(options.knowledge, show));
    ice::platform::ScanWorkers workers(to_worker_settings(options.knowledge, show));
    static_cast<void>(start_worker(workers, show));
    ice::platform::start_in_background(program, to_words(options));

    show(std::format(
        "\nICE now runs in the background. It checks every new or changed file in:{}\n\n"
        "When it finds something, you get a message, and the ice cube next to the clock gets a "
        "red or yellow dot. ICE starts again when you sign in to Windows, so leave it in this "
        "folder:\n  {}\n\nTo stop all of this, use: ice stop",
        list_of_folders(options), to_display(program.parent_path())));
    show('\n' + about_scripts());
    show('\n' + about_programs());
    if (ice::platform::is_marked_as_downloaded(program)) {
        show(std::format("\nWindows has marked ICE as downloaded, so it may ask you every time "
                         "before it starts ICE. This PowerShell command ends that:\n"
                         "  Unblock-File \"{}\"",
                         to_display(program)));
    }
    return ExitCode::ok;
}

ExitCode stop_command(Arguments arguments)
{
    if (!arguments.empty()) {
        throw WrongUsage("stop doesn't need anything else");
    }
    const bool was_running = ice::platform::stop_in_background();
    show(was_running ? "ICE has stopped. It doesn't start with Windows anymore."
                     : "ICE wasn't running in the background. It doesn't start with Windows.");
    if (checks_scripts()) {
        show("Nobody checks scripts before they run now, except for your other antivirus.");
    }
    if (checks_programs()) {
        show("Nobody checks programs when they start now, except for your other antivirus.");
    }
    return ExitCode::ok;
}
