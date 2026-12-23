// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/rule.h"

#include <string>
#include <string_view>
#include <vector>

namespace ice {

// Reads rules in the YARA language, which most security tools understand:
//
//     rule bad_address {
//         meta:
//             description = "An address that belongs to an attacker"
//             ice_verdict = "suspicious"     // or "malicious"
//         strings:
//             $address = "evil.example.com" nocase
//             $program = { 4D 5A ?? 00 [2] 4? }
//         condition:
//             $address and $program at 0 and filesize < 100KB
//     }
//
// This covers the most common part of the language. Regular expressions, loops,
// modules and jumps of different lengths aren't supported yet.
//
// Throws std::runtime_error with the file name and the line for everything it
// doesn't understand. A rule that is quietly left out would be a hole.
[[nodiscard]] std::vector<Rule> parse_rules(std::string_view text, const std::string& file_name);

} // namespace ice
