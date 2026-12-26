// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/rule_engine.h"

#include <vector>

namespace ice {

// The rule files that come with ICE, from the folder /rules. The ones in
// /rules/yara-x are only there for YARA-X, because our own engine can't read them.
[[nodiscard]] std::vector<RuleFile> builtin_rules(Engine engine = default_engine);

// The rules for malware families from /third_party/families. This is empty if ICE was built
// without YARA-X.
[[nodiscard]] CompiledRules family_rules();

} // namespace ice
