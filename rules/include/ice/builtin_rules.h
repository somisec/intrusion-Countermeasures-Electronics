// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/rule.h"

#include <vector>

namespace ice {

// The rules that come with ICE, from the files in /rules.
[[nodiscard]] std::vector<Rule> builtin_rules();

} // namespace ice
