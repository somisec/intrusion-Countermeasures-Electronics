// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/rule_parser.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace ice {
namespace {

// A rule file can come from anyone, so nothing in it may grow without a limit.
constexpr std::size_t longest_string = 1000;
constexpr std::size_t most_strings = 10'000;
constexpr int deepest_condition = 100;

// Words with a meaning in YARA. A rule can't have one of these as its name.
constexpr auto reserved_words = std::to_array<std::string_view>(
    {"all",       "and",         "any",      "ascii",     "at",         "base64",  "base64wide",
     "condition", "contains",    "defined",  "endswith",  "entrypoint", "false",   "filesize",
     "for",       "fullword",    "global",   "icontains", "iendswith",  "iequals", "import",
     "in",        "include",     "int16",    "int16be",   "int32",      "int32be", "int8",
     "int8be",    "istartswith", "matches",  "meta",      "nocase",     "none",    "not",
     "of",        "or",          "private",  "rule",      "startswith", "strings", "them",
     "true",      "uint16",      "uint16be", "uint32",    "uint32be",   "uint8",   "uint8be",
     "wide",      "xor"});

bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

bool is_letter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool is_word_character(char c)
{
    return is_letter(c) || is_digit(c) || c == '_';
}

std::optional<std::uint8_t> hex_digit(char c)
{
    if (is_digit(c)) {
        return static_cast<std::uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<std::uint8_t>(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<std::uint8_t>(c - 'A' + 10);
    }
    return std::nullopt;
}

// Goes through the text from start to end. There is one function for every part
// of the language, and each of them takes exactly its own part of the text.
class RuleReader {
public:
    RuleReader(std::string_view text, const std::string& file_name)
        : text_(text), file_name_(file_name)
    {
        // Text files can start with an invisible mark that tells their encoding.
        if (text_.starts_with("\xEF\xBB\xBF")) {
            position_ = 3;
        }
    }

    std::vector<Rule> read_all()
    {
        std::vector<Rule> rules;
        while (skip_space()) {
            rules.push_back(read_rule());
        }
        return rules;
    }

private:
    // --- Small steps through the text ---

    [[noreturn]] void fail(const std::string& problem) const
    {
        const auto line =
            std::count(text_.begin(), text_.begin() + static_cast<std::ptrdiff_t>(position_), '\n');
        throw std::runtime_error(file_name_ + ", line " + std::to_string(line + 1) + ": " +
                                 problem);
    }

    [[nodiscard]] std::string_view rest() const { return text_.substr(position_); }

    // The next character, or 0 at the end of the text.
    [[nodiscard]] char next() const { return rest().empty() ? '\0' : rest().front(); }

    // Skips spaces, line ends and comments. Gives false at the end of the text.
    bool skip_space()
    {
        while (!rest().empty()) {
            if (rest().starts_with("//")) {
                position_ = std::min(text_.find('\n', position_), text_.size());
            } else if (rest().starts_with("/*")) {
                const std::size_t end = text_.find("*/", position_ + 2);
                if (end == std::string_view::npos) {
                    fail("this comment never ends");
                }
                position_ = end + 2;
            } else if (std::string_view(" \t\r\n").find(next()) != std::string_view::npos) {
                ++position_;
            } else {
                return true;
            }
        }
        return false;
    }

    // Takes a symbol, if it comes next.
    bool take(std::string_view symbol)
    {
        skip_space();
        if (!rest().starts_with(symbol)) {
            return false;
        }
        position_ += symbol.size();
        return true;
    }

    void expect(std::string_view symbol)
    {
        if (!take(symbol)) {
            fail("expected " + std::string(symbol) + " here");
        }
    }

    // The word that comes next, without taking it. Empty if there is none.
    std::string_view next_word()
    {
        skip_space();
        const std::string_view text = rest();
        if (text.empty() || is_digit(text.front())) {
            return {};
        }
        const auto end = std::ranges::find_if_not(text, is_word_character);
        return text.substr(0, static_cast<std::size_t>(end - text.begin()));
    }

    std::string_view take_word()
    {
        const std::string_view word = next_word();
        position_ += word.size();
        return word;
    }

    bool take_word(std::string_view expected)
    {
        if (next_word() != expected) {
            return false;
        }
        position_ += expected.size();
        return true;
    }

    // --- rule name : tag { ... } ---

    Rule read_rule()
    {
        for (const std::string_view word : {"import", "include", "global", "private"}) {
            if (next_word() == word) {
                fail("ICE doesn't support \"" + std::string(word) + "\" yet");
            }
        }
        if (!take_word("rule")) {
            fail("expected the word \"rule\" here");
        }

        Rule rule;
        rule.name = take_word();
        if (rule.name.empty()) {
            fail("a rule needs a name");
        }
        if (std::ranges::find(reserved_words, rule.name) != reserved_words.end()) {
            fail("a rule can't be called \"" + rule.name + "\", because that word has a meaning");
        }
        if (take(":")) {
            do {
                if (take_word().empty()) { // tags only help to sort rules
                    fail("expected a tag here");
                }
            } while (!next_word().empty());
        }
        expect("{");
        if (take_word("meta")) {
            expect(":");
            read_meta(rule);
        }
        if (take_word("strings")) {
            expect(":");
            read_strings(rule);
        }
        if (!take_word("condition")) {
            fail("expected the word \"condition\" here");
        }
        expect(":");

        used_.assign(rule.strings.size(), false);
        rule.condition = read_condition(rule);
        for (std::size_t i = 0; i < used_.size(); ++i) {
            // Most likely a typing mistake. A name with _ in front says it's on purpose.
            if (!used_[i] && !rule.strings[i].name.starts_with("$_")) {
                fail("the condition of " + rule.name + " doesn't use " + rule.strings[i].name);
            }
        }
        expect("}");
        return rule;
    }

    // --- meta: name = "text" ---

    void read_meta(Rule& rule)
    {
        while (next_word() != "strings" && next_word() != "condition") {
            const std::string_view name = take_word();
            if (name.empty()) {
                fail("expected the word \"condition\" here");
            }
            expect("=");
            skip_space();
            if (next() == '"') {
                const std::string text = read_text();
                if (name == "description") {
                    rule.description = text;
                } else if (name == "ice_verdict") {
                    rule.verdict = to_verdict(text);
                }
            } else if (!take_word("true") && !take_word("false")) {
                take("-");
                static_cast<void>(read_constant());
            }
        }
    }

    [[nodiscard]] Verdict to_verdict(std::string_view text) const
    {
        for (const Verdict verdict : {Verdict::suspicious, Verdict::malicious}) {
            if (text == to_string(verdict)) {
                return verdict;
            }
        }
        fail("ice_verdict has to be \"suspicious\" or \"malicious\"");
    }

    // Text in quotes. \x41 is another way to write A.
    std::string read_text()
    {
        std::string text;
        ++position_; // the first quote
        while (next() != '"') {
            const char c = next();
            if (rest().empty() || c == '\n') {
                fail("the quote at the end of this text is missing");
            }
            ++position_;
            text += c == '\\' ? read_escape() : c;
        }
        ++position_; // the last quote
        return text;
    }

    // What comes after a backslash.
    char read_escape()
    {
        const char c = next();
        ++position_;
        switch (c) {
        case '"':
        case '\\':
            return c;
        case 'n':
            return '\n';
        case 'r':
            return '\r';
        case 't':
            return '\t';
        case 'x':
            if (rest().size() >= 2) {
                const auto high = hex_digit(rest()[0]);
                const auto low = hex_digit(rest()[1]);
                if (high && low) {
                    position_ += 2;
                    return static_cast<char>(*high << 4 | *low);
                }
            }
            break;
        default:
            break;
        }
        --position_;
        fail("after a backslash, YARA only knows \\\\, \\\", \\n, \\r, \\t and \\x with two hex "
             "digits");
    }

    // --- strings: $name = "text" nocase ---

    void read_strings(Rule& rule)
    {
        while (take("$")) {
            RuleString string;
            string.name = "$" + take_rest_of_name();
            // A plain $ is a string without a name, and there can be many of those.
            if (string.name != "$" && find_string(rule, string.name)) {
                fail("there are two strings called " + string.name);
            }
            expect("=");
            skip_space();
            if (next() == '"') {
                string.patterns = read_text_patterns();
            } else if (take("{")) {
                string.patterns.push_back({read_hex_string(), false, false});
            } else if (next() == '/') {
                fail("ICE doesn't support regular expressions yet");
            } else {
                fail("expected a text in quotes or hex bytes in { }");
            }
            rule.strings.push_back(std::move(string));
            if (rule.strings.size() > most_strings) {
                fail("this rule has too many strings");
            }
        }
        if (rule.strings.empty()) {
            fail("expected a string here, such as $name = \"text\"");
        }
        if (next_word() != "condition") {
            fail("ICE doesn't support \"" + std::string(next_word()) + "\" here yet");
        }
    }

    // Names of strings may also start with a digit, or have no letters at all.
    std::string take_rest_of_name()
    {
        std::string name;
        while (is_word_character(next())) {
            name += next();
            ++position_;
        }
        return name;
    }

    std::vector<Pattern> read_text_patterns()
    {
        const std::string text = read_text();
        if (text.empty() || text.size() > longest_string) {
            fail("a string needs between 1 and " + std::to_string(longest_string) + " bytes");
        }
        bool nocase = false;
        bool ascii = false;
        bool wide = false;
        bool fullword = false;
        for (bool more = true; more;) {
            more = false;
            for (const auto& [name, option] :
                 {std::pair("nocase", &nocase), std::pair("ascii", &ascii),
                  std::pair("wide", &wide), std::pair("fullword", &fullword)}) {
                if (take_word(name)) {
                    *option = true;
                    more = true;
                }
            }
        }

        Pattern narrow{{}, fullword, false};
        Pattern broad{{}, fullword, true};
        for (const char c : text) {
            // Without bit 20, a small letter and its capital are the same.
            const auto byte = static_cast<std::uint8_t>(c);
            const PatternByte exact =
                nocase && is_letter(c) ? PatternByte{static_cast<std::uint8_t>(byte & 0xDF), 0xDF}
                                       : PatternByte{byte, 0xFF};
            narrow.bytes.push_back(exact);
            broad.bytes.push_back(exact);
            broad.bytes.push_back({0x00, 0xFF});
        }
        std::vector<Pattern> patterns;
        if (ascii || !wide) {
            patterns.push_back(std::move(narrow));
        }
        if (wide) {
            patterns.push_back(std::move(broad));
        }
        return patterns;
    }

    // Everything after the { of { 4D 5A ?? 4? [2] 00 }
    std::vector<PatternByte> read_hex_string()
    {
        std::vector<PatternByte> bytes;
        bool jump_before = true; // a string can't start or end with a jump
        while (!take("}")) {
            if (take("[")) {
                const std::uint64_t length = read_constant();
                if (!take("]")) {
                    fail("ICE only supports jumps with one fixed length yet, such as [4]");
                }
                if (jump_before) {
                    fail("there has to be a byte in front of a jump");
                }
                check_length(bytes.size(), length);
                bytes.insert(bytes.end(), static_cast<std::size_t>(length), PatternByte{});
                jump_before = true;
                continue;
            }
            check_length(bytes.size(), 1);
            bytes.push_back(read_hex_byte());
            jump_before = false;
        }
        if (jump_before) {
            fail("hex bytes can't be empty or end with a jump");
        }
        if (std::ranges::none_of(bytes,
                                 [](const PatternByte& byte) { return byte.mask == 0xFF; })) {
            fail("this string needs at least one complete byte, such as 4D");
        }
        return bytes;
    }

    void check_length(std::size_t length, std::uint64_t more) const
    {
        if (more > longest_string || length + more > longest_string) {
            fail("a string can have " + std::to_string(longest_string) + " bytes at most");
        }
    }

    PatternByte read_hex_byte()
    {
        PatternByte byte;
        for (int i = 0; i < 2; ++i) {
            const char c = next();
            const auto digit = hex_digit(c);
            if (!digit && c != '?') {
                fail(c == '(' || c == '~' ? "ICE doesn't support ( ) and ~ in hex bytes yet"
                                          : "expected two hex digits here, such as 4D");
            }
            byte.value = static_cast<std::uint8_t>(byte.value << 4 | digit.value_or(0));
            byte.mask = static_cast<std::uint8_t>(byte.mask << 4 | (digit ? 0x0F : 0x00));
            ++position_;
        }
        return byte;
    }

    // --- condition: $a and (any of ($b*) or filesize < 100KB) ---
    //
    // "or" comes first here, because it binds weakest: a and b or c means
    // (a and b) or c.

    Condition read_condition(Rule& rule)
    {
        Condition first = read_and(rule);
        if (next_word() != "or") {
            return first;
        }
        Either either;
        either.parts.push_back(std::move(first));
        while (take_word("or")) {
            either.parts.push_back(read_and(rule));
        }
        return {std::move(either)};
    }

    Condition read_and(Rule& rule)
    {
        Condition first = read_single(rule);
        if (next_word() != "and") {
            return first;
        }
        Both both;
        both.parts.push_back(std::move(first));
        while (take_word("and")) {
            both.parts.push_back(read_single(rule));
        }
        return {std::move(both)};
    }

    Condition read_single(Rule& rule)
    {
        // Every ( and every "not" calls this function again, and too many calls
        // inside each other would crash the program.
        if (depth_ == deepest_condition) {
            fail("this condition has too many parts inside each other");
        }
        ++depth_;
        Condition condition = read_single_unlimited(rule);
        --depth_;
        return condition;
    }

    Condition read_single_unlimited(Rule& rule)
    {
        if (take_word("not")) {
            Opposite opposite;
            opposite.part.push_back(read_single(rule));
            return {std::move(opposite)};
        }
        if (take("(")) {
            Condition inside = read_condition(rule);
            expect(")");
            return inside;
        }
        if (next() == '$') {
            return {read_string_found(rule)};
        }
        if (take_word("true")) {
            return {true};
        }
        if (take_word("false")) {
            return {false};
        }
        if (take_word("any")) {
            return {read_strings_of(rule, 1)};
        }
        if (take_word("none")) {
            return {read_strings_of(rule, 0)};
        }
        if (take_word("all")) {
            EnoughStrings all = read_strings_of(rule, 0);
            all.least = all.strings.size();
            return {std::move(all)};
        }

        const Number left = read_number(rule);
        if (left.kind == Number::Kind::constant && next_word() == "of") {
            return {read_strings_of(rule, left.value)};
        }
        Comparison comparison{left, read_relation(), {}};
        comparison.right = read_number(rule);
        return {comparison};
    }

    // $a, $a at 0 or $a in (0..100)
    StringFound read_string_found(Rule& rule)
    {
        ++position_; // the $
        StringFound found{use_string(rule, "$" + take_rest_of_name())};
        RuleString::Place place;
        if (take_word("at")) {
            place.from = read_constant();
            place.to = place.from;
        } else if (take_word("in")) {
            expect("(");
            place.from = read_constant();
            expect("..");
            place.to = read_constant();
            expect(")");
            if (place.from > place.to) {
                fail("the first number has to be the smaller one");
            }
        } else {
            return found;
        }
        std::vector<RuleString::Place>& places = rule.strings[found.string].places;
        found.place = places.size();
        places.push_back(place);
        return found;
    }

    // Everything after "2" in: 2 of them, 2 of ($a, $b*)
    EnoughStrings read_strings_of(Rule& rule, std::uint64_t least)
    {
        if (!take_word("of")) {
            fail("expected the word \"of\" here");
        }
        std::vector<bool> chosen(rule.strings.size(), false);
        if (take_word("them")) {
            chosen.assign(chosen.size(), true);
        } else {
            expect("(");
            do {
                expect("$");
                choose_strings(rule, "$" + take_rest_of_name(), chosen);
            } while (take(","));
            expect(")");
        }

        EnoughStrings enough{{}, least};
        for (std::size_t i = 0; i < chosen.size(); ++i) {
            if (chosen[i]) {
                enough.strings.push_back(i);
                used_[i] = true;
            }
        }
        if (enough.strings.empty()) {
            fail("this rule has no strings");
        }
        return enough;
    }

    // $word* stands for every string that starts with $word.
    void choose_strings(const Rule& rule, const std::string& name, std::vector<bool>& chosen)
    {
        if (next() != '*') {
            chosen[use_string(rule, name)] = true;
            return;
        }
        ++position_;
        bool any = false;
        for (std::size_t i = 0; i < chosen.size(); ++i) {
            if (rule.strings[i].name.starts_with(name)) {
                chosen[i] = true;
                any = true;
            }
        }
        if (!any) {
            fail("there is no string that starts with " + name);
        }
    }

    [[nodiscard]] static std::optional<std::size_t> find_string(const Rule& rule,
                                                                std::string_view name)
    {
        const auto found = std::ranges::find(rule.strings, name, &RuleString::name);
        if (found == rule.strings.end()) {
            return std::nullopt;
        }
        return static_cast<std::size_t>(found - rule.strings.begin());
    }

    std::size_t use_string(const Rule& rule, const std::string& name)
    {
        const std::optional<std::size_t> number =
            name == "$" ? std::nullopt : find_string(rule, name);
        if (!number) {
            fail("there is no string " + name + " in this rule");
        }
        used_[*number] = true;
        return *number;
    }

    Comparison::Relation read_relation()
    {
        using enum Comparison::Relation;
        // The long ones first, or <= would be read as <
        for (const auto& [symbol, relation] :
             {std::pair("==", equal), std::pair("!=", not_equal), std::pair("<=", less_or_equal),
              std::pair(">=", more_or_equal), std::pair("<", less), std::pair(">", more)}) {
            if (take(symbol)) {
                return relation;
            }
        }
        fail("expected a comparison here, such as < or ==");
    }

    // filesize, #a, uint16(0) or a constant
    Number read_number(const Rule& rule)
    {
        Number number;
        if (take("#")) {
            number.kind = Number::Kind::count;
            number.string = use_string(rule, "$" + take_rest_of_name());
            return number;
        }
        if (is_digit(next())) {
            number.value = read_constant();
            return number;
        }
        if (take_word("filesize")) {
            number.kind = Number::Kind::file_size;
            return number;
        }
        const std::string_view word = next_word();
        for (const auto& [name, bytes, highest_first] :
             {FromFile{"uint8", 1, false}, FromFile{"uint16", 2, false},
              FromFile{"uint32", 4, false}, FromFile{"uint8be", 1, true},
              FromFile{"uint16be", 2, true}, FromFile{"uint32be", 4, true}}) {
            if (word == name) {
                position_ += word.size();
                expect("(");
                number = {Number::Kind::from_file, read_constant(), 0, bytes, highest_first};
                expect(")");
                if (number.value > remembered_bytes - bytes) {
                    fail("ICE can only read numbers from the first " +
                         std::to_string(remembered_bytes) + " bytes of a file");
                }
                return number;
            }
        }
        fail(word.empty() ? "expected a condition here"
                          : "ICE doesn't support \"" + std::string(word) + "\" in a condition yet");
    }

    struct FromFile {
        std::string_view name;
        std::size_t bytes;
        bool highest_first;
    };

    // 123, 0x7B, 100KB or 2MB
    std::uint64_t read_constant()
    {
        skip_space();
        const bool hex = rest().starts_with("0x");
        const std::string_view digits = rest().substr(hex ? 2 : 0);
        std::uint64_t value = 0;
        const auto [end, error] =
            std::from_chars(digits.data(), digits.data() + digits.size(), value, hex ? 16 : 10);
        if (error == std::errc::invalid_argument) {
            fail("expected a number here");
        }
        std::uint64_t unit = 1;
        position_ = static_cast<std::size_t>(end - text_.data());
        if (!hex && rest().starts_with("KB")) {
            unit = 1024;
            position_ += 2;
        } else if (!hex && rest().starts_with("MB")) {
            unit = 1024 * 1024;
            position_ += 2;
        }
        constexpr auto largest =
            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
        if (error == std::errc::result_out_of_range || value > largest / unit) {
            fail("this number is too large");
        }
        if (is_word_character(next())) {
            fail("this isn't a number");
        }
        return value * unit;
    }

    std::string_view text_;
    const std::string& file_name_;
    std::size_t position_ = 0;
    int depth_ = 0;
    std::vector<bool> used_; // which strings of this rule its condition uses
};

} // namespace

std::vector<Rule> parse_rules(std::string_view text, const std::string& file_name)
{
    return RuleReader(text, file_name).read_all();
}

} // namespace ice
