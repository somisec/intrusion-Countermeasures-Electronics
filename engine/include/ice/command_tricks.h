// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/rule_info.h"
#include "ice/shortcut_info.h"

#include <string_view>
#include <vector>

namespace ice {

// Windows has programs that do whatever a command says, such as PowerShell. Attackers like that:
// if everything is in the command, there is no file that an antivirus could check. But such
// commands have something about them that harmless ones hardly ever need:
//
//   hidden_command       it's scrambled, so nobody sees what it does
//   download_and_run     it runs something straight from the internet
//   script_in_command    there is a whole script in it
//   command_in_registry  it gets its real command from the registry
//   disguised_script     it runs a script that looks like something else
//   hidden_file          it runs a file that Windows doesn't show
//   hidden_end           there are so many blanks in it that Windows doesn't show its end
//
// Gives what it has found, like the rules for files. `command` is in UTF-8.
[[nodiscard]] std::vector<RuleInfo> tricks_in(std::string_view command);

// The same for a shortcut, which is a command in a file. It knows one more trick:
//
//   data_in_shortcut     there is something else behind the end of the shortcut
[[nodiscard]] std::vector<RuleInfo> tricks_in(const ShortcutInfo& shortcut);

} // namespace ice
