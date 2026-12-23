// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "cli.h"

// ice trust
// ice trust <file>
// `arguments` holds everything after the word "trust".
[[nodiscard]] ExitCode trust_command(Arguments arguments);
