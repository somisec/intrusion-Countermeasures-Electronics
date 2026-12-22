// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "cli.h"

#include <span>

// ice scan <folder or file> [--hashes <file>] [--quarantine] [--threads <number>]
//          [--show-errors]
// `args` holds everything after the word "scan".
[[nodiscard]] ExitCode scan_command(std::span<wchar_t*> args);
