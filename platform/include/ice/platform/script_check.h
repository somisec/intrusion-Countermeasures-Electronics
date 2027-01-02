// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <filesystem>

namespace ice::platform {

// If ice-amsi.dll is on a list in the registry, Windows loads it into PowerShell and all other
// programs that run scripts, and asks it about every one of them. There is a second DLL for old
// programs with 32 bits.
//
// That's a change for the whole PC. So only an administrator can make it, and the DLLs have to be
// in a folder where nobody else can replace them.

// Whether this can work at all. A PC with an ARM processor can't load these DLLs into its own
// programs.
[[nodiscard]] bool can_check_scripts();

struct ScriptCheck {
    // Whether Windows asks ICE. Programs that have started before that don't know about it.
    bool is_on = false;

    // Whether both DLLs are the same as the ones in the folder of ICE. After an update, they
    // aren't.
    bool is_up_to_date = false;

    // Somebody can set up Windows in a way that it only uses such DLLs with a signature, and ICE
    // doesn't have one yet. Normally, that's off.
    bool needs_signature = false;
};
[[nodiscard]] ScriptCheck look_at_script_check(const std::filesystem::path& folder_of_ice);

// Copies both DLLs from the folder of ICE, and puts them on the list. Throws std::runtime_error if
// that doesn't work, also if this PC can't load them.
void turn_on_script_check(const std::filesystem::path& folder_of_ice);

// Removes all of it again. Gives false if there was nothing. If a program still uses a DLL, Windows
// deletes the file with the next restart.
bool turn_off_script_check();

} // namespace ice::platform
