// SPDX-License-Identifier: GPL-3.0-or-later
#include "word_puzzle.h"

#include "letters.h"
#include "utf8.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <iterator>
#include <utility>

namespace ice {
namespace {

// Brackets in brackets in brackets ... Nobody needs more of them, and each one needs some memory.
constexpr int deepest = 12;

// Even a script that consists of nothing but puzzles needs less.
constexpr std::size_t work_for_each_byte = 30;
constexpr std::size_t some_more = 100'000;

void skip_blanks(std::string_view& rest)
{
    while (!rest.empty() && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '\r' ||
                             rest[0] == '\n' || rest[0] == '`')) {
        rest.remove_prefix(1);
    }
}

char small_letter(char c)
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}

// Takes this word, which has to be in small letters. In the script, a backtick in the middle of it
// changes nothing.
bool take(std::string_view& rest, std::string_view word)
{
    std::string_view after = rest;
    for (const char c : word) {
        while (after.starts_with('`')) {
            after.remove_prefix(1);
        }
        if (after.empty() || small_letter(after[0]) != c) {
            return false;
        }
        after.remove_prefix(1);
    }
    rest = after;
    return true;
}

// The same with blanks around it.
bool take_alone(std::string_view& rest, std::string_view word)
{
    std::string_view after = rest;
    skip_blanks(after);
    if (!take(after, word)) {
        return false;
    }
    skip_blanks(after);
    rest = after;
    return true;
}

// The bracket at the end of something. What comes after it isn't a part of the puzzle anymore.
bool take_end(std::string_view& rest)
{
    std::string_view after = rest;
    skip_blanks(after);
    if (!take(after, ")")) {
        return false;
    }
    rest = after;
    return true;
}

// An operator of PowerShell, such as -f. But not the start of a longer word, such as -Force
bool take_operator(std::string_view& rest, std::string_view word)
{
    std::string_view after = rest;
    skip_blanks(after);
    const char next = take(after, word) && !after.empty() ? small_letter(after[0]) : 'a';
    if (next >= 'a' && next <= 'z') {
        return false;
    }
    skip_blanks(after);
    rest = after;
    return true;
}

// A dot, a name and a bracket, such as .Replace( or ."Replace"(
bool take_method(std::string_view& rest, std::string_view name)
{
    std::string_view after = rest;
    if (!take_alone(after, ".")) {
        return false;
    }
    const std::size_t quote = size_of_quote(after);
    after.remove_prefix(quote);
    if (!take(after, name)) {
        return false;
    }
    after.remove_prefix(quote > 0 ? size_of_quote(after) : 0);
    if (!take_alone(after, "(")) {
        return false;
    }
    rest = after;
    return true;
}

// Such as 72 or 0x48
std::optional<char32_t> take_number(std::string_view& rest)
{
    std::string_view after = rest;
    const int base = take(after, "0x") ? 16 : 10;
    std::uint32_t number = 0;
    const char* const end = after.data() + after.size();
    const auto [stop, error] = std::from_chars(after.data(), end, number, base);
    if (error != std::errc()) {
        return std::nullopt;
    }
    rest = after.substr(static_cast<std::size_t>(stop - after.data()));
    return static_cast<char32_t>(number);
}

bool is_double_quote(std::string_view quote)
{
    // Those from a document have three bytes, and only the last one says which quote it is.
    return quote[0] == '"' || (quote[0] == '\xE2' && quote[2] >= '\x9C');
}

} // namespace

std::size_t size_of_quote(std::string_view text)
{
    if (text.starts_with('"') || text.starts_with('\'')) {
        return 1;
    }
    const bool is_from_a_document =
        text.starts_with("\xE2\x80") && text.size() > 2 && text[2] >= '\x98' && text[2] <= '\x9E';
    return is_from_a_document ? 3 : 0;
}

PuzzleSolver::PuzzleSolver(std::size_t size_of_script)
    : work_left_(size_of_script * work_for_each_byte + some_more),
      letters_left_(size_of_script + some_more)
{
}

std::optional<PuzzleSolver::Answer> PuzzleSolver::solve(std::string_view script)
{
    steps_ = 0;
    std::string_view rest = script;
    Words words = sum(rest, 0);
    if (!words || words->size() != 1 || steps_ == 0 || words->front().size() > letters_left_) {
        return std::nullopt;
    }
    letters_left_ -= words->front().size();
    return Answer{script.size() - rest.size(), std::move(words->front())};
}

bool PuzzleSolver::work(std::size_t amount)
{
    work_left_ -= std::min(amount, work_left_);
    return work_left_ > 0;
}

bool PuzzleSolver::add(std::string& text, std::string_view more)
{
    if (!work(more.size())) {
        return false;
    }
    text += more;
    return true;
}

// 'Hel', 'lo'
PuzzleSolver::Words PuzzleSolver::list(std::string_view& rest, int depth)
{
    std::vector<std::string> all;
    std::string_view after = rest;
    do {
        Words words = sum(after, depth);
        if (!words || !work(words->size() * sizeof(std::string))) {
            return std::nullopt;
        }
        std::ranges::move(*words, std::back_inserter(all));
        rest = after;
    } while (take_alone(after, ","));
    return all;
}

// 'Hel' + 'lo', and in Visual Basic "Hel" & "lo"
PuzzleSolver::Words PuzzleSolver::sum(std::string_view& rest, int depth)
{
    Words words = piece(rest, depth);
    while (words && words->size() == 1) {
        std::string_view after = rest;
        if (!take_alone(after, "+") && !take_alone(after, "&")) {
            break;
        }
        const Words more = piece(after, depth);
        if (!more || more->size() != 1 || !add(words->front(), more->front())) {
            break;
        }
        rest = after;
        ++steps_;
    }
    return words;
}

PuzzleSolver::Words PuzzleSolver::piece(std::string_view& rest, int depth)
{
    std::string_view after = rest;
    if (take(after, "[string]") && after.starts_with("::")) {
        after = rest; // a function, and otherwise it only says what follows
    }
    Words words = depth <= deepest && work() ? simple_piece(after, depth) : std::nullopt;
    if (!words) {
        return std::nullopt;
    }
    while (change(*words, after, depth)) {
        ++steps_;
    }
    rest = after;
    return words;
}

PuzzleSolver::Words PuzzleSolver::simple_piece(std::string_view& rest, int depth)
{
    if (size_of_quote(rest) > 0) {
        return in_quotes(rest);
    }
    switch (rest.empty() ? '\0' : rest[0]) {
    case '[':
        if (Words words = letter(rest)) {
            return words;
        }
        if (Words words = letters(rest)) {
            return words;
        }
        return joined(rest, depth);
    case '-':
        return joined(rest, depth);
    case '(':
    case '$':
    case '@':
        return in_brackets(rest, depth);
    default:
        return std::nullopt;
    }
}

// Two quotes in a row stand for one that belongs to the text.
PuzzleSolver::Words PuzzleSolver::in_quotes(std::string_view& rest)
{
    const bool is_double = is_double_quote(rest);
    const auto size_of_end = [is_double](std::string_view at) {
        const std::size_t size = size_of_quote(at);
        return size > 0 && is_double_quote(at) == is_double ? size : 0;
    };
    // The last one is the first byte of a quote from a document.
    constexpr Letters special("'\"`\xE2");
    std::string text;
    std::string_view after = rest.substr(size_of_quote(rest));
    while (true) {
        const std::size_t normal = special.before_first_in(after);
        if (normal == after.size() || !work() || !add(text, after.substr(0, normal))) {
            return std::nullopt; // it has no end
        }
        after.remove_prefix(normal);
        if (const std::size_t end = size_of_end(after); end > 0) {
            after.remove_prefix(end);
            const std::size_t second = size_of_end(after);
            if (second == 0) {
                rest = after;
                return std::vector{text};
            }
            after.remove_prefix(second);
            text += is_double ? '"' : '\'';
            continue;
        }
        if (after[0] != '`' || !is_double) {
            text += after[0];
        }
        after.remove_prefix(1);
    }
}

// [char]72 or [char](0x48) or [char][byte]72
PuzzleSolver::Words PuzzleSolver::letter(std::string_view& rest)
{
    std::string_view after = rest;
    if (!take(after, "[char]")) {
        return std::nullopt;
    }
    const bool has_bracket = take_alone(after, "(");
    skip_blanks(after);
    if (take(after, "[byte]") || take(after, "[int]")) {
        skip_blanks(after);
    }
    const std::optional<char32_t> number = take_number(after);
    if (!number || (has_bracket && !take_end(after))) {
        return std::nullopt;
    }
    rest = after;
    ++steps_;
    std::vector<std::string> words(1);
    append_utf8(words.front(), *number);
    return words;
}

// [char[]](72, 101, 108, 108, 111)
PuzzleSolver::Words PuzzleSolver::letters(std::string_view& rest)
{
    std::string_view after = rest;
    if (!take(after, "[char[]]")) {
        return std::nullopt;
    }
    skip_blanks(after);
    take(after, "@");
    if (!take_alone(after, "(")) {
        return std::nullopt;
    }
    std::vector<std::string> words;
    do {
        const std::optional<char32_t> number = take_number(after);
        if (!number || !work(sizeof(std::string))) {
            return std::nullopt;
        }
        append_utf8(words.emplace_back(), *number);
    } while (take_alone(after, ","));
    if (!take_end(after)) {
        return std::nullopt;
    }
    rest = after;
    return words;
}

// ('Hel', 'lo') or $('Hel' + 'lo')
PuzzleSolver::Words PuzzleSolver::in_brackets(std::string_view& rest, int depth)
{
    std::string_view after = rest;
    after.remove_prefix(rest[0] == '(' ? 0 : 1);
    if (!take_alone(after, "(")) {
        return std::nullopt;
    }
    Words words = list(after, depth + 1);
    if (!words || !take_end(after)) {
        return std::nullopt;
    }
    rest = after;
    return words;
}

// -join ('Hel', 'lo') or [string]::Join('', ('Hel', 'lo'))
PuzzleSolver::Words PuzzleSolver::joined(std::string_view& rest, int depth)
{
    std::string_view after = rest;
    Words words;
    std::string between;
    if (take_operator(after, "-join")) {
        if (size_of_quote(after) > 0) {
            return std::nullopt; // the list is in front of it, and nobody knows what it is
        }
        words = piece(after, depth + 1);
    } else if (take(after, "[string]::join(")) {
        skip_blanks(after);
        words = list(after, depth + 1);
        if (!words || !take_end(after)) {
            return std::nullopt;
        }
        between = words->front();
        words->erase(words->begin());
    }
    words = words ? join(*words, between) : std::nullopt;
    if (words) {
        rest = after;
        ++steps_;
    }
    return words;
}

bool PuzzleSolver::change(std::vector<std::string>& words, std::string_view& rest, int depth)
{
    std::string_view after = rest;
    Words changed;
    if (take_operator(after, "-join")) {
        const Words between = piece(after, depth + 1);
        changed = between && between->size() == 1 ? join(words, between->front()) : std::nullopt;
    } else if (words.size() != 1) {
        return false;
    } else if (take_operator(after, "-f")) {
        const Words more = list(after, depth + 1);
        changed = more ? fill_in(words.front(), *more) : std::nullopt;
    } else if (take_operator(after, "-replace") || take_operator(after, "-creplace") ||
               take_operator(after, "-ireplace")) {
        const Words more = list(after, depth + 1); // with only one, that one gets removed
        if (more && more->size() <= 2) {
            changed = replace(words.front(), more->front(), more->size() == 2 ? more->back() : "");
        }
    } else if (take_method(after, "replace")) {
        const Words more = list(after, depth + 1);
        if (more && more->size() == 2 && take_end(after)) {
            changed = replace(words.front(), more->front(), more->back());
        }
    } else if (take_method(after, "tostring") && take_end(after)) {
        changed = words;
    }
    if (!changed) {
        return false;
    }
    words = std::move(*changed);
    rest = after;
    return true;
}

PuzzleSolver::Words PuzzleSolver::join(const std::vector<std::string>& words,
                                       std::string_view between)
{
    std::vector<std::string> answer(1);
    for (const std::string& word : words) {
        if (!add(answer.front(), &word == words.data() ? "" : between) ||
            !add(answer.front(), word)) {
            return std::nullopt;
        }
    }
    return answer;
}

// "{1}{0}" with the words 'lo' and 'Hel'
PuzzleSolver::Words PuzzleSolver::fill_in(std::string_view pattern,
                                          const std::vector<std::string>& words)
{
    std::vector<std::string> answer(1);
    while (!pattern.empty()) {
        if (pattern.starts_with("{{") || pattern.starts_with("}}")) {
            answer.front() += pattern[0];
            pattern.remove_prefix(2);
            continue;
        }
        if (pattern[0] != '{') {
            answer.front() += pattern[0];
            pattern.remove_prefix(1);
            continue;
        }
        pattern.remove_prefix(1);
        const std::optional<char32_t> number = take_number(pattern);
        if (!number || *number >= words.size() || !pattern.starts_with('}') ||
            !add(answer.front(), words[*number])) {
            return std::nullopt;
        }
        pattern.remove_prefix(1);
    }
    return answer;
}

PuzzleSolver::Words PuzzleSolver::replace(std::string_view text, std::string_view from,
                                          std::string_view to)
{
    if (from.empty()) {
        return std::nullopt;
    }
    std::vector<std::string> answer(1);
    while (true) {
        const std::size_t place = text.find(from);
        if (!add(answer.front(), text.substr(0, place))) {
            return std::nullopt;
        }
        if (place == std::string_view::npos) {
            return answer;
        }
        if (!add(answer.front(), to)) {
            return std::nullopt;
        }
        text.remove_prefix(place + from.size());
    }
}

} // namespace ice
