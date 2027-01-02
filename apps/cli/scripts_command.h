// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "cli.h"

// ice scripts [on|off]
// Lets Windows ask ICE before it runs a script, or ends that. Without a word, it says how it is
// now.
[[nodiscard]] ExitCode scripts_command(Arguments arguments);

// What somebody should know who starts ICE in the background.
[[nodiscard]] std::string about_scripts();

// Whether Windows asks ICE. It only gets an answer while ICE runs in the background.
[[nodiscard]] bool checks_scripts();
