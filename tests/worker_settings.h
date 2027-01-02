// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/platform/scan_worker.h"

#include "temp_folder.h"

#include <filesystem>
#include <string>
#include <utility>

// Visual Studio can look for memory errors while the tests run. That needs more than the sandbox
// allows.
#ifdef __SANITIZE_ADDRESS__
inline constexpr bool checks_memory = true;
#else
inline constexpr bool checks_memory = false;
#endif

// The real ice-worker.exe, but only with these rules.
[[nodiscard]] inline ice::platform::WorkerSettings worker_with_rules(std::string rules = "")
{
    ice::platform::WorkerSettings settings;
    settings.program = std::filesystem::path(ICE_WORKER).make_preferred();
    settings.sandbox = !on_wine() && !checks_memory; // Wine has no sandbox
    settings.builtin_rules = false;
    settings.rule_files = {{"test.yar", std::move(rules)}};
    return settings;
}

// The one from test_worker.cpp, which does what the files tell it to do.
[[nodiscard]] inline ice::platform::WorkerSettings obedient_worker()
{
    ice::platform::WorkerSettings settings = worker_with_rules();
    settings.program = std::filesystem::path(ICE_TEST_WORKER).make_preferred();
    settings.rule_files = {{"obedient", ""}};
    return settings;
}
