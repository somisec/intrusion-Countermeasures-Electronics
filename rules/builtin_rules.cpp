// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/builtin_rules.h"

#include "embedded_files.h"

#include "ice/rule_parser.h"

#include <cstdint>
#include <iterator>
#include <string>

namespace ice {

std::vector<Rule> builtin_rules()
{
    std::vector<Rule> rules;
    for (const EmbeddedFile& file : embedded_files) {
        std::vector<std::uint8_t> bytes(file.scrambled.begin(), file.scrambled.end());
        scramble(bytes, embedded_key, 0);
        std::vector<Rule> more =
            parse_rules(std::string(bytes.begin(), bytes.end()), std::string(file.name));
        rules.insert(rules.end(), std::make_move_iterator(more.begin()),
                     std::make_move_iterator(more.end()));
    }
    return rules;
}

} // namespace ice
