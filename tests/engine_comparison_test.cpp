// SPDX-License-Identifier: GPL-3.0-or-later
//
// Makes thousands of random rules and files, and runs both engines on them. Every
// difference is a mistake in one of the two.
//
// A few things are left out because the engines treat them differently on purpose:
// hex bytes without a single complete one, which ICE refuses, and numbers behind the
// end of a file, where YARA-X 1.25 has a bug (https://github.com/VirusTotal/yara-x/pull/952).

#include "ice/rule_engine.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <random>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

// The files are always larger than this, and no rule reads a number behind it.
constexpr std::size_t smallest_file = 64;

// Makes one random case after the other. The same number at the start always gives the
// same cases, on every computer.
class RandomCase {
public:
    explicit RandomCase(unsigned seed) : random_(seed) {}

    [[nodiscard]] std::string rules(std::size_t count)
    {
        std::string text;
        for (std::size_t i = 0; i < count; ++i) {
            text += rule("rule_" + std::to_string(i));
        }
        return text;
    }

    // A file with some of the strings from these rules in it.
    [[nodiscard]] Bytes file()
    {
        Bytes file;
        const std::size_t size = smallest_file + below(200);
        while (file.size() < size) {
            const Bytes piece = chance(40) ? bytes(below(12)) : pick(pieces_);
            file.insert(file.end(), piece.begin(), piece.end());
        }
        return file;
    }

private:
    [[nodiscard]] std::size_t below(std::size_t limit) { return random_() % limit; }
    [[nodiscard]] bool chance(std::size_t percent) { return below(100) < percent; }
    template <typename T> [[nodiscard]] T pick(const std::vector<T>& from)
    {
        return from[below(from.size())];
    }

    // Only a few different bytes, or the strings would never be in the files.
    [[nodiscard]] std::uint8_t byte()
    {
        return pick(Bytes{'a', 'b', 'A', 'B', '1', '_', ' ', 0x00, 0xFF});
    }
    [[nodiscard]] Bytes bytes(std::size_t count)
    {
        Bytes result(count);
        std::ranges::generate(result, [this] { return byte(); });
        return result;
    }

    [[nodiscard]] std::string text_string()
    {
        const Bytes text = bytes(1 + below(6));
        std::string rule = "\"";
        for (const std::uint8_t c : text) {
            rule += std::format("\\x{:02x}", c);
        }
        rule += '"';

        Bytes piece = text;
        for (const std::string option : {"nocase", "ascii", "wide", "fullword"}) {
            if (!chance(30)) {
                continue;
            }
            rule += ' ' + option;
            if (option == "nocase") {
                for (std::uint8_t& c : piece) {
                    const bool letter = (c & 0xDF) >= 'A' && (c & 0xDF) <= 'Z';
                    c = static_cast<std::uint8_t>(letter && chance(50) ? c ^ 0x20 : c);
                }
            } else if (option == "wide" && chance(70)) {
                Bytes wide;
                for (const std::uint8_t c : piece) {
                    wide.insert(wide.end(), {c, 0});
                }
                piece = wide;
            }
        }
        pieces_.push_back(piece);
        return rule;
    }

    [[nodiscard]] std::string hex_string()
    {
        Bytes piece{byte()};
        std::string rule = std::format("{{ {:02X} ", piece.front());
        for (std::size_t i = below(6); i > 0; --i) {
            const std::uint8_t c = byte();
            if (chance(8)) {
                const Bytes skipped = bytes(1 + below(4));
                piece.insert(piece.end(), skipped.begin(), skipped.end());
                rule += std::format("[{}] ", skipped.size());
            }
            piece.push_back(c);
            rule += chance(60)   ? std::format("{:02X} ", c)
                    : chance(35) ? std::string("?? ")
                    : chance(50) ? std::format("{:X}? ", c >> 4)
                                 : std::format("?{:X} ", c & 0x0F);
        }
        pieces_.push_back(piece);
        return rule + '}';
    }

    [[nodiscard]] std::string number()
    {
        if (!names_.empty() && chance(35)) {
            return '#' + pick(names_);
        }
        if (chance(35)) {
            return "filesize";
        }
        if (chance(50)) {
            const auto name = pick(std::vector<std::string>{"uint8", "uint16", "uint32", "uint8be",
                                                            "uint16be", "uint32be"});
            return std::format("{}({})", name, below(smallest_file - 4));
        }
        return pick(
            std::vector<std::string>{"0", "1", "2", "3", "0x61", "97", "100", "24929", "1KB"});
    }

    // 2 of ($a, $b*)
    [[nodiscard]] std::string some_of_the_strings()
    {
        const auto how_many =
            pick(std::vector<std::string>{"any", "all", "none", "0", "1", "2", "3"});
        if (chance(50)) {
            return how_many + " of them";
        }
        std::string list;
        for (std::size_t i = 1 + below(3); i > 0; --i) {
            const std::string name = pick(names_);
            list += (list.empty() ? "$" : ", $") + (chance(60) ? name : name.substr(0, 2) + '*');
        }
        return how_many + " of (" + list + ')';
    }

    [[nodiscard]] std::string condition(int depth = 0)
    {
        if (depth < 4 && chance(60)) {
            switch (below(4)) {
            case 0:
                return '(' + condition(depth + 1) + ')';
            case 1:
                return condition(depth + 1) + " and " + condition(depth + 1);
            case 2:
                return condition(depth + 1) + " or " + condition(depth + 1);
            default:
                return "not " + condition(depth + 1);
            }
        }
        if (names_.empty() || chance(25)) {
            const auto relation = pick(std::vector<std::string>{"==", "!=", "<", "<=", ">", ">="});
            return number() + ' ' + relation + ' ' + number();
        }
        if (chance(35)) {
            return some_of_the_strings();
        }
        const std::string name = '$' + pick(names_);
        if (chance(50)) {
            return name;
        }
        const std::size_t place = pick(std::vector<std::size_t>{0, 0, 1, 2, 3, 10, 30});
        return chance(50) ? std::format("{} at {}", name, place)
                          : std::format("{} in ({}..{})", name, place, place + below(20));
    }

    [[nodiscard]] std::string rule(const std::string& rule_name)
    {
        std::string strings;
        names_.clear();
        // The _ in front tells both engines that a string doesn't have to be used.
        for (const std::string name : {"_a", "_a1", "_ab", "_b", "_b2"}) {
            if (chance(45)) {
                names_.push_back(name);
                strings += std::format("        ${} = {}\n", name,
                                       chance(60) ? text_string() : hex_string());
            }
        }
        std::string text = "rule " + rule_name + " {\n";
        if (!names_.empty()) {
            text += "    strings:\n" + strings;
        }
        return text + "    condition:\n        " + condition() + "\n}\n";
    }

    std::mt19937 random_;
    std::vector<std::string> names_; // the strings of the current rule
    std::vector<Bytes> pieces_;      // something that fits each string of all rules
};

std::vector<std::string> names_of_matches(ice::RuleScan& scan, const Bytes& file)
{
    scan.start(file.size());
    scan.add(file);
    std::vector<std::string> names;
    for (const ice::RuleInfo& rule : scan.finish()) {
        names.push_back(rule.name);
    }
    return names;
}

TEST(Engines, AgreeAboutThousandsOfRandomRules)
{
    constexpr std::size_t sets = 200;
    constexpr std::size_t rules_in_a_set = 20;
    constexpr std::size_t files_for_a_set = 30;

    std::size_t matches = 0;
    for (std::size_t set = 0; set < sets; ++set) {
        RandomCase random(static_cast<unsigned>(set));
        const std::string text = random.rules(rules_in_a_set);
        const auto own = ice::load_rules({{"random.yar", text}}, ice::Engine::ice);
        const auto yara_x = ice::load_rules({{"random.yar", text}}, ice::Engine::yara_x);
        const std::unique_ptr<ice::RuleScan> own_scan = own->new_scan();
        const std::unique_ptr<ice::RuleScan> yara_x_scan = yara_x->new_scan();

        for (std::size_t i = 0; i < files_for_a_set; ++i) {
            const Bytes file = random.file();
            const std::vector<std::string> found = names_of_matches(*own_scan, file);
            ASSERT_EQ(found, names_of_matches(*yara_x_scan, file))
                << "in set " << set << " with this file:\n"
                << testing::PrintToString(file) << "\nand these rules:\n"
                << text;
            matches += found.size();
        }
    }
    // If nearly every rule matched, or nearly none, this test would say little.
    constexpr std::size_t all = sets * rules_in_a_set * files_for_a_set;
    EXPECT_GT(matches, all / 5);
    EXPECT_LT(matches, all * 4 / 5);
}

} // namespace
