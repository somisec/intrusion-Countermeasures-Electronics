// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "cli.h"

#include "ice/platform/trusted_files.h"

#include <span>

// The files that the current user trusts.
[[nodiscard]] ice::platform::TrustedFiles trusted_files();

// ice trust
// ice trust <file>
// `args` holds everything after the word "trust".
[[nodiscard]] ExitCode trust_command(std::span<wchar_t*> args);
