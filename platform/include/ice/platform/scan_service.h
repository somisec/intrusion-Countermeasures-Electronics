// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/rule_engine.h"
#include "ice/scan_messages.h"

#include <cstddef>
#include <functional>
#include <memory>

namespace ice::platform {

// The other side of scan_worker.h: this is what ice-worker.exe does all the time. Windows
// keeps that program locked up, so it can only use the files that it gets.

struct LoadedRules {
    std::unique_ptr<const RuleEngine> engine;
    std::size_t builtin_files = 0; // these come first, and then the ones from the user
};

// Gets the rules ready. If there is a mistake in one of them, it throws std::runtime_error
// with an explanation for the user.
using LoadRules = std::function<LoadedRules(const WorkerSetup&)>;

// Looks into files until ICE has no more of them. ICE has started this program with the pipe
// as the only word on its command line. Gives the exit code of the program.
int serve_scans(const LoadRules& load_rules);

} // namespace ice::platform
