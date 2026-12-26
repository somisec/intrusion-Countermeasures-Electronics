// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/changed_files.h"
#include "ice/knowledge.h"
#include "ice/platform/scan_worker.h"
#include "ice/verdict.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace ice::platform {

// Scans every new or changed file in some folders, for as long as this object exists.
//
// It works in the background with a single thread, and it needs hardly any memory while
// nothing happens. A file is scanned a moment after its last change, so another program
// can be faster and open it before that.
class LiveScan {
public:
    // Gets every file with the result of its scan. The result says "error" for a file
    // that couldn't be read after several attempts, or that is too large.
    using OnResult = std::function<void(const std::filesystem::path&, const ScanResult&)>;

    // Gets a message when a folder can't be watched, for example because somebody
    // unplugged the drive, or when nothing can look into files anymore.
    using OnProblem = std::function<void(const std::string&)>;

    struct Settings {
        ChangedFiles::Settings files;

        // ICE checks a file over this size in small steps, so the others don't have to wait.
        // It only starts when no other program is writing to the file anymore.
        std::uint64_t large_file = 64 * 1024 * 1024;

        // Files over this size are left to a full scan. Windows can't start a program that is
        // larger, and reading a huge virtual disk after every change would take minutes.
        std::uint64_t largest_file = 4ULL * 1024 * 1024 * 1024;

        // How long it collects changes before it looks at them. That way, the PC doesn't
        // have to wake up for every single one.
        std::chrono::milliseconds collect_for{250};

        // After this time without work, it ends the worker. That gives back all memory for
        // scanning.
        std::chrono::milliseconds stay_ready_for{30'000};

        // If Windows loses some changes, ICE looks through the whole folder. That's a lot of
        // work. So the pause before the next search is at least this long, and at least ten
        // times as long as the last search. Otherwise, malware could keep the PC busy.
        std::chrono::milliseconds shortest_pause{60'000};
        int pause_per_search_time = 10;

        // How much Windows can remember for each folder until ICE asks. More than 64 KB
        // doesn't work with folders on other computers.
        std::size_t buffer_size = 64 * 1024;
    };

    // The knowledge and the workers have to stay in memory as long as this object. Both
    // functions are called from other threads, but never at the same time.
    //
    // If a folder can't be opened, that's a problem to report, and the others still
    // work. Throws std::runtime_error if there is none left. The thread that makes this
    // object has to live at least as long, because Windows ends its requests with it.
    LiveScan(const std::vector<std::filesystem::path>& folders, const Knowledge& knowledge,
             ScanWorkers& workers, OnResult on_result, OnProblem on_problem,
             const Settings& settings);

    // Stops as soon as the current file is done.
    ~LiveScan();

    LiveScan(const LiveScan&) = delete;
    LiveScan& operator=(const LiveScan&) = delete;

private:
    class Watcher;
    std::unique_ptr<Watcher> watcher_;
};

} // namespace ice::platform
