// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/knowledge.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/trusted_files.h"
#include "ice/sha256.h"
#include "ice/verdict.h"

#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>

namespace ice::platform {

// A program that does something bad, because of its command or because of who has started it. What
// is in its file is another question.
struct FoundProgram {
    std::string name;       // such as powershell.exe
    std::string command;    // all of it, in one line
    std::string started_by; // the file of the other program. Empty if nobody knows
    ScanResult result;

    enum class State {
        runs,         // it's only suspicious, so ICE lets it run
        was_ended,    // by ICE
        was_over,     // before ICE could do something
        out_of_reach, // it has more rights than ICE
    };
    State state = State::runs;

    // If the user trusts this, ICE doesn't say anything about the same command anymore.
    Sha256Digest to_trust{};
};

// Looks at every program of this user in the moment when it starts, for as long as this object
// exists. It hears about them from ice-service.exe, and while there is no such service, it only
// waits.
//
// It ends a program with a malicious command, or with a malicious file. Until then, the program has
// already run for a few milliseconds.
class ProgramWatch {
public:
    using OnProgram = std::function<void(const FoundProgram&)>;

    // Gets the file of a program, or a library that a program has loaded. ICE checks every file
    // only once, as long as nobody changes it.
    using OnFile = std::function<void(const std::filesystem::path&, const ScanResult&)>;
    using OnProblem = std::function<void(const std::string&)>;

    struct Settings {
        // Where ICE remembers which files are clean, until after the next start of the PC. If it's
        // empty, ICE forgets them.
        std::filesystem::path memory{};

        // How long it waits until it looks for the service again.
        std::chrono::milliseconds time_between_tries{5'000};

        // After this time without a new file, the worker ends. That gives back its memory.
        std::chrono::milliseconds stay_ready_for{30'000};

        // Only the tests have others. Without an owner, it's the account of the service.
        std::wstring name_of_pipe = name_for_this_user();
        std::wstring owner_of_pipe{};
        [[nodiscard]] static std::wstring name_for_this_user();
    };

    // The first three have to stay in memory as long as this object. The functions are called from
    // other threads, but never at the same time. The list of trusted files is read again whenever
    // there is a finding.
    ProgramWatch(const Knowledge& knowledge, const TrustedFiles& trusted, ScanWorkers& workers,
                 OnProgram on_program, OnFile on_file, OnProblem on_problem,
                 const Settings& settings);

    // Stops as soon as the current file is done.
    ~ProgramWatch();

    ProgramWatch(const ProgramWatch&) = delete;
    ProgramWatch& operator=(const ProgramWatch&) = delete;

private:
    class Watcher;
    std::unique_ptr<Watcher> watcher_;
};

} // namespace ice::platform
