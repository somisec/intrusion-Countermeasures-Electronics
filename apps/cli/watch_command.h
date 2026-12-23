// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "cli.h"

// ice watch [folder...] [options]
// Shows what ICE finds in new and changed files, until the user presses Ctrl+C.
[[nodiscard]] ExitCode watch_command(Arguments arguments);

// ice start [folder...] [options]
// The same in the background, now and every time the user signs in to Windows.
[[nodiscard]] ExitCode start_command(Arguments arguments);

// ice stop
[[nodiscard]] ExitCode stop_command(Arguments arguments);
