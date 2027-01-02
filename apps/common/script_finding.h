// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "notice.h"

#include "ice/platform/script_service.h"

#include <string>

// What ICE has found in a script, in a few lines without a line break at the end.
[[nodiscard]] std::string describe(const ice::platform::FoundScript& script);

[[nodiscard]] Notice to_notice(const ice::platform::FoundScript& script);
