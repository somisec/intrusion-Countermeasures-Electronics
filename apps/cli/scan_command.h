// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "cli.h"

// ice scan <folder or file> [options]
// `arguments` holds everything after the word "scan".
[[nodiscard]] ExitCode scan_command(Arguments arguments);
