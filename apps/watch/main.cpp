// SPDX-License-Identifier: GPL-3.0-or-later
// ice-watch, the program that checks new and changed files in the background. `ice start`
// and `ice stop` control it.

#include "arguments.h"
#include "finding.h"
#include "finding_filter.h"
#include "findings_file.h"
#include "inbox.h"
#include "knowledge_options.h"
#include "notice.h"
#include "program_finding.h"
#include "script_finding.h"
#include "tray_window.h"
#include "watch_options.h"
#include "wording.h"

#include "ice/knowledge.h"
#include "ice/platform/background.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/live_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/program_watch.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/script_service.h"
#include "ice/platform/text.h"
#include "ice/verdict.h"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace {

WatchOptions read_options()
{
    WatchOptions options;
    Arguments arguments(ice::platform::background_options());
    while (!arguments.empty()) {
        if (!read_watch_option(arguments.next(), arguments, options)) {
            throw std::runtime_error("The saved options don't work with this version of ICE");
        }
    }
    return options;
}

// Everything that ICE has in memory should make room first when other programs need it. The
// worker has the same setting.
void let_others_have_the_memory()
{
    MEMORY_PRIORITY_INFORMATION low{MEMORY_PRIORITY_LOW};
    SetProcessInformation(GetCurrentProcess(), ProcessMemoryPriority, &low, sizeof(low));
}

// ICE needs some memory only while it starts. Windows can use that for other programs.
void give_back_memory()
{
    HEAP_OPTIMIZE_RESOURCES_INFORMATION all_of_it{};
    all_of_it.Version = HEAP_OPTIMIZE_RESOURCES_CURRENT_VERSION;
    HeapSetInformation(nullptr, HeapOptimizeResources, &all_of_it, sizeof(all_of_it));
    SetProcessWorkingSetSize(GetCurrentProcess(), static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1));
}

void run()
{
    let_others_have_the_memory();
    const WatchOptions options = read_options();
    const auto nobody_listens = [](const std::string&) {};
    const ice::Knowledge knowledge = load_knowledge(options.knowledge, nobody_listens);
    ice::platform::WorkerSettings settings = to_worker_settings(options.knowledge, nobody_listens);
    settings.in_background = true;
    // Scripts have a worker of their own. Somebody waits for those, so a huge file shouldn't be in
    // their way, and a file that breaks the worker shouldn't help a script.
    ice::platform::ScanWorkers workers_for_scripts(ice::platform::settings_for_scripts(settings));
    ice::platform::ScanWorkers workers(std::move(settings));
    static_cast<void>(start_worker(workers, nobody_listens)); // if it can't, that's the end

    Inbox inbox;
    ice::platform::TrustedFiles trusted = trusted_files();
    FindingFilter filter(trusted);
    FindingsFile findings_file(ice::platform::user_data_folder() / L"findings.txt");
    std::atomic<std::uint64_t> checked_files = 0;

    // The scan calls these two from its own threads, and so does everything below.
    const auto on_result = [&](const std::filesystem::path& path, const ice::ScanResult& result) {
        if (result.verdict() != ice::Verdict::error && !is_blocked(result)) {
            ++checked_files;
        }
        if (path == findings_file.path() && ice::platform::is_only_a_text(path, result)) {
            return; // ICE itself has written the start of a script into it
        }
        if (filter.is_news(path, result)) {
            findings_file.add(describe(path, result));
            // The program that blocks a file also tells the user about it, so a second
            // message from ICE wouldn't help anybody. And a text can't do any harm, so nobody
            // has to hear about it every time when they save their write-up about hacking.
            if (!is_blocked(result) && !ice::platform::is_only_a_text(path, result)) {
                inbox.add(to_finding(path, result));
            }
        }
    };
    const auto on_problem = [&](const std::string& message) {
        findings_file.add(std::format("problem: {}", message));
        inbox.add_problem(message);
    };
    RepeatFilter script_filter;
    const auto on_script = [&](const ice::platform::FoundScript& script) {
        if (script_filter.is_news(script.to_trust, script.was_blocked,
                                  RepeatFilter::Clock::now())) {
            findings_file.add(describe(script));
            inbox.add(to_notice(script));
        }
    };
    ProgramFilter program_filter;
    const auto on_program = [&](const ice::platform::FoundProgram& program) {
        if (program_filter.is_news(program, ProgramFilter::Clock::now())) {
            findings_file.add(describe(program));
            inbox.add(to_notice(program));
        }
    };

    const ice::platform::LiveScan live_scan(folders_to_watch(options), knowledge, workers,
                                            on_result, on_problem, {});
    std::optional<ice::platform::ScriptService> script_service;
    try {
        script_service.emplace(knowledge, trusted, workers_for_scripts, on_script, on_problem,
                               ice::platform::ScriptService::Settings());
    } catch (const std::exception& error) {
        on_problem(std::format("ICE can't check scripts: {}", error.what()));
    }
    // Without the service for that, this does nothing.
    ice::platform::ProgramWatch::Settings settings_for_programs;
    settings_for_programs.memory = ice::platform::user_data_folder() / L"programs";
    const ice::platform::ProgramWatch program_watch(knowledge, trusted, workers, on_program,
                                                    on_result, on_problem, settings_for_programs);
    give_back_memory();
    // `ice start` waits for this window, because now everything works.
    TrayWindow window({inbox, filter, trusted, findings_file, checked_files});
    window.run();
}

void show_text(const std::string& text, UINT kind)
{
    MessageBoxW(nullptr, ice::platform::to_utf16(text).c_str(), L"ICE", MB_OK | kind);
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    // From here on, Windows only loads DLLs from its own folder. A linker flag in
    // CMakeLists.txt does the same for the DLLs that ICE needs to start.
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    // One ICE is enough. The mutex stays open until this program ends.
    CreateMutexW(nullptr, FALSE, L"Local\\ICE background watcher");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        show_text("ICE is already running. Look for the ice cube next to the clock.",
                  MB_ICONINFORMATION);
        return 0;
    }

    try {
        run();
        return 0;
    } catch (const std::exception& error) {
        show_text(std::format("ICE can't check your files in the background: {}", error.what()),
                  MB_ICONERROR);
        return 1;
    }
}
