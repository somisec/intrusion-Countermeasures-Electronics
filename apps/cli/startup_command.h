// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "cli.h"

// Shows everything that Windows starts by itself, and checks the files behind it.
[[nodiscard]] ExitCode startup_command(Arguments arguments);
