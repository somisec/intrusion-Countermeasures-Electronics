// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "cli.h"
#include "finding.h"

#include <vector>

// Asks whether these files may go to quarantine, and moves them if the answer is
// yes. Does nothing if there are none.
void offer_quarantine(const std::vector<Finding>& findings);

// ice quarantine
// ice quarantine restore <number>
// `arguments` holds everything after the word "quarantine".
[[nodiscard]] ExitCode quarantine_command(Arguments arguments);
