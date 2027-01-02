// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/knowledge.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/trusted_files.h"
#include "ice/sha256.h"
#include "ice/verdict.h"

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>

namespace ice::platform {

// Before Windows runs a script, it asks every antivirus on the PC. For ICE, a small DLL gets this
// question, ice-amsi.dll. It's inside of the program that wants to run the script, such as
// PowerShell. This is the other side, which answers the questions of the DLL.

// A script that ICE has found something in.
struct FoundScript {
    std::string program;     // what wanted to run it, such as powershell.exe
    std::string name;        // mostly the file that it comes from. Empty if there is none
    std::string start;       // of the script, in one line
    bool is_program = false; // .NET also asks about whole programs that aren't in a file
    ScanResult result;
    bool was_blocked = false; // or it was only suspicious, and ICE has let it run

    // If the user trusts this, ICE won't block the script anymore. It's either the script itself,
    // or the file that it comes from.
    Sha256Digest to_trust{};
};

// The same settings as for files, but nobody has to wait for long.
[[nodiscard]] WorkerSettings settings_for_scripts(WorkerSettings settings);

// Answers the questions about the scripts of this user, for as long as this object exists.
class ScriptService {
public:
    using OnFound = std::function<void(const FoundScript&)>;
    using OnProblem = std::function<void(const std::string&)>;

    struct Settings {
        // So many scripts can have their turn at the same time. The others have to wait.
        std::size_t threads = 4;

        // After this time without a script, the worker ends. That gives back its memory.
        std::chrono::milliseconds stay_ready_for{30'000};

        // Only the tests have another one.
        std::wstring name_of_pipe = name_for_this_user();
        [[nodiscard]] static std::wstring name_for_this_user();
    };

    // The first three have to stay in memory as long as this object. Both functions are called from
    // other threads, but never at the same time. The list of trusted files is read again whenever
    // there is a finding.
    //
    // Throws std::runtime_error if another program answers the questions already.
    ScriptService(const Knowledge& knowledge, const TrustedFiles& trusted, ScanWorkers& workers,
                  OnFound on_found, OnProblem on_problem, const Settings& settings);

    // Stops as soon as the current scripts are done.
    ~ScriptService();

    ScriptService(const ScriptService&) = delete;
    ScriptService& operator=(const ScriptService&) = delete;

private:
    class Service;
    std::unique_ptr<Service> service_;
};

} // namespace ice::platform
