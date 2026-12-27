// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "cli.h"

// Shows everything that ICE can find out about one file, and what is inside if it's a program.
[[nodiscard]] ExitCode inspect_command(Arguments arguments);
