// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random rule files at the rule parser. If a file turns out to be valid,
// the rules also have to scan it, in two different ways that must agree.

#include "ice/rule_parser.h"
#include "ice/rule_set.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::span bytes(data, size);
    try {
        const std::string_view text(reinterpret_cast<const char*>(data), size);
        const ice::RuleSet rules(ice::parse_rules(text, "fuzz.yar"));

        ice::RuleScan scan(rules);
        scan.start();
        scan.add(bytes);
        const std::vector<const ice::Rule*> in_one_piece = scan.finish();

        scan.start();
        for (std::size_t i = 0; i < size; i += 3) {
            scan.add(bytes.subspan(i, size - i < 3 ? size - i : 3));
        }
        if (scan.finish() != in_one_piece) {
            std::abort(); // the fuzzer saves the input and shows where it happened
        }
    } catch (const std::runtime_error&) {
        // Refusing a broken rule file is right. Anything else is a bug.
    } catch (const std::invalid_argument&) {
        // Two rules with the same name.
    }
    return 0;
}
