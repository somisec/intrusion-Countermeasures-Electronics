// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace ice::platform {

// ice.exe starts and stops the program that watches files in the background,
// ice-watch.exe. This is how the two find each other.

// The background program has a window that nobody can see. It opens this window when it
// is ready, and it stops when somebody closes the window.
inline constexpr wchar_t background_window[] = L"ICE background watcher";

// Starts the program, now and every time the user signs in to Windows. If it's already
// running, it starts again. `options` are for the program, which reads them itself.
//
// Throws std::runtime_error if the program doesn't start. Then it doesn't start with
// Windows either.
void start_in_background(const std::filesystem::path& program,
                         const std::vector<std::wstring>& options);

// Stops the program, and it doesn't start with Windows anymore. Gives false if it wasn't
// running. Throws std::runtime_error if it keeps running.
bool stop_in_background();

// What start_in_background got as options, or nothing.
[[nodiscard]] std::vector<std::wstring> background_options();

// Whether the program is running right now.
[[nodiscard]] bool is_running_in_background();

// Whether somebody started this program with "Run as administrator".
[[nodiscard]] bool runs_as_administrator();

// Whether this program may change something for the whole PC. That's also true without "Run as
// administrator" if there is no difference on this PC.
[[nodiscard]] bool has_all_rights();

// Runs this program once more as administrator, and waits until it's done. Windows asks the user
// for permission. Gives the exit code, or nothing if the user says no. Throws WindowsError if it
// doesn't start.
[[nodiscard]] std::optional<std::uint32_t>
run_again_as_administrator(const std::wstring& arguments);

// Whether Windows marked a file as downloaded from the internet. It can ask the user
// every time before it runs such a program.
[[nodiscard]] bool is_marked_as_downloaded(const std::filesystem::path& file);

// The program that is running right now.
[[nodiscard]] std::filesystem::path path_of_this_program();

} // namespace ice::platform
