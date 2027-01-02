// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/rule_info.h"

#include <string>
#include <vector>

namespace ice {

// A program that has just started. All texts are in UTF-8.
struct StartedProgram {
    std::string file{}; // with its folder
    std::string command{};
    std::string parent{}; // the file of the program that has started it. Empty if nobody knows
};

// Windows has programs that can do great harm if they get the right command. One of them deletes
// all backups, for example, and another one reads the passwords of everybody. Attackers like that,
// because they don't have to bring any malware for it.
//
// This knows the commands that attacks use. If there is hardly any harmless reason for one, it's
// malicious, and ICE ends the program. Everything else is suspicious.
//
// tricks_in() is for commands that are only written down somewhere, and one of those can start
// several programs. Here, Windows has started the program already. All others that it starts come
// here as well, so this only looks at the one. That's why nothing happens if somebody only writes
// about an attack: git commit -m "Find vssadmin delete shadows"
[[nodiscard]] std::vector<RuleInfo> attacks_in(const StartedProgram& program);

} // namespace ice
