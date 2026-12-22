// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/pattern.h"
#include "ice/verdict.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

namespace ice {

// A condition of a rule, for example
//
//     filesize < 100KB and ($shell at 0 or 2 of ($word*))
//
// It is stored as a tree: "and" has two parts, and one of them is an "or" with
// two parts of its own.
struct Condition;

// $shell, or with a place: $shell at 0, $shell in (0..100)
struct StringFound {
    std::size_t string = 0;        // its number in Rule::strings
    std::size_t place = any_place; // its number in RuleString::places
    static constexpr std::size_t any_place = static_cast<std::size_t>(-1);
};

// any of them, 2 of ($word*)
struct EnoughStrings {
    std::vector<std::size_t> strings;
    std::uint64_t least = 1; // 0 means that none of them may be there
};

// A scan keeps this many bytes from the start of a file, for uint16(0) and the
// like.
inline constexpr std::size_t remembered_bytes = 4096;

// A number that is known at the end of the scan.
struct Number {
    enum class Kind {
        constant,  // 100KB
        file_size, // filesize
        count,     // #word: how often a string was found
        from_file, // uint16(0): a number that is stored in the file
    };
    Kind kind = Kind::constant;
    std::uint64_t value = 0;    // the constant, or the place in the file
    std::size_t string = 0;     // only for `count`
    std::size_t bytes = 0;      // only for `from_file`: 1, 2 or 4
    bool highest_first = false; // only for `from_file`: uint16be instead of uint16
};

// filesize < 100KB
struct Comparison {
    enum class Relation { equal, not_equal, less, less_or_equal, more, more_or_equal };
    Number left;
    Relation relation = Relation::equal;
    Number right;
};

struct Both { // and
    std::vector<Condition> parts;
};
struct Either { // or
    std::vector<Condition> parts;
};
struct Opposite {                // not
    std::vector<Condition> part; // always one, but a struct can't contain itself
};

struct Condition {
    std::variant<bool, StringFound, EnoughStrings, Comparison, Both, Either, Opposite> what = false;
};

// Something a rule looks for, such as $shell = "/bin/sh" ascii wide
struct RuleString {
    std::string name;
    std::vector<Pattern> patterns; // two of them for "ascii wide"

    // The places that the condition asks for. "$shell at 5" is from 5 to 5.
    struct Place {
        std::uint64_t from = 0;
        std::uint64_t to = 0;
    };
    std::vector<Place> places;
};

struct Rule {
    std::string name;
    std::string description; // from its "meta" part, in plain words for the user
    Verdict verdict = Verdict::suspicious;
    std::vector<RuleString> strings;
    Condition condition;
};

} // namespace ice
