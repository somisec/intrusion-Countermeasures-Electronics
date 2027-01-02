// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <filesystem>

namespace ice::platform {

// ICE in the background can only hear about programs that start if there is a service for that,
// ice-service.exe. Windows starts it together with the PC. It has an account of its own with a
// single right, see ice/platform/program_reporter.h.
//
// That's a change for the whole PC. So only an administrator can make it, and the service has to be
// in a folder where nobody else can replace it.

struct ProgramCheck {
    bool is_on = false;      // whether there is a service
    bool is_running = false; // whether it works right now

    // Whether it's the same as the one in the folder of ICE. After an update, it isn't.
    bool is_up_to_date = false;

    std::uint32_t error = 0; // why it has stopped, if it isn't running
};
[[nodiscard]] ProgramCheck look_at_program_check(const std::filesystem::path& folder_of_ice);

// Sets up the service and starts it. Throws std::runtime_error if that doesn't work, and then it
// leaves nothing behind.
void turn_on_program_check(const std::filesystem::path& folder_of_ice);

// Removes all of it again. Gives false if there was nothing.
bool turn_off_program_check();

} // namespace ice::platform
