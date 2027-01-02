// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "cli.h"

#include <string>

// ice programs [on|off]
// Lets ICE in the background check every program as soon as it starts, or ends that. Without a
// word, it says how it is now.
[[nodiscard]] ExitCode programs_command(Arguments arguments);

// What somebody should know who starts ICE in the background.
[[nodiscard]] std::string about_programs();

// Whether ICE hears about programs that start. It only does something with that while it runs in
// the background.
[[nodiscard]] bool checks_programs();
