// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <span>
#include <string>

namespace ice {

// Turns a script into a text that rules can read. `script` is exactly what some program has in its
// memory, and that's mostly UTF-16. The result is in UTF-8.
//
// Attackers cut words into pieces, so that nobody finds them:
//
//     'Hel' + 'lo'     or     H`el`lo     or     "{1}{0}" -f 'lo', 'Hel'
//
// The script puts them together again as soon as it runs. If there is something like that in it, a
// second copy of it follows, and there, all of these words are in one piece. Texts that are hidden
// as Base64 come last.
//
// The result always starts with the end of a line. So nobody can write a script that looks like
// another kind of file to a rule, because those have to be right at the start.
[[nodiscard]] std::string readable_script(std::span<const std::uint8_t> script);

} // namespace ice
