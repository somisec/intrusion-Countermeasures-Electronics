// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/script_text.h"

#include "base64.h"
#include "letters.h"
#include "utf8.h"
#include "word_puzzle.h"

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace ice {
namespace {

// Nobody looks for a shorter word than eight letters, and those become eleven in Base64.
constexpr std::size_t shortest_base64 = 11;
constexpr std::size_t enough_base64 = 64;

// In UTF-16, every second byte of an English word is zero. And there are always some of those in a
// script, because that's what its commands are made of.
std::size_t zeros_of_utf16(std::span<const std::uint8_t> script)
{
    std::size_t count = 0;
    for (std::size_t i = 1; i < script.size(); i += 2) {
        count += script[i] == 0 ? 1U : 0U;
    }
    return count;
}

std::string to_text(std::span<const std::uint8_t> script)
{
    const std::string_view bytes(reinterpret_cast<const char*>(script.data()), script.size());
    const std::size_t zeros = script.size() % 2 == 0 ? zeros_of_utf16(script) : 0;
    if (zeros == 0) {
        return std::string(bytes);
    }
    // Nothing ends at a zero here. Somebody could put one in front of the part that matters.
    std::string text = utf8_from_utf16(script, AtAZero::go_on);
    if (zeros < script.size() / 8) {
        // Most of it isn't English, or it's something else. So the rules get both.
        text += '\n';
        text += bytes;
    }
    return text;
}

// Nearly all of it has to be something that is on a keyboard.
bool is_readable(std::string_view text)
{
    const auto letters = std::ranges::count_if(
        text, [](char c) { return (c >= ' ' && c <= '~') || (c >= '\t' && c <= '\r'); });
    return static_cast<std::size_t>(letters) * 10 >= text.size() * 9;
}

// The script once more, but with every cut word in one piece.
std::string with_whole_words(std::string_view text)
{
    // A puzzle can start with one of these. The last one is the first byte of a quote from a
    // document.
    constexpr Letters starts("'\"([-$\xE2");
    // PowerShell leaves out the first one of these, and cmd.exe the other one.
    constexpr Letters useless("`^");
    constexpr Letters all("'\"([-$\xE2`^");

    PuzzleSolver solver(text.size());
    std::string whole;
    whole.reserve(text.size());
    while (true) {
        const std::size_t normal = all.before_first_in(text);
        whole += text.substr(0, normal);
        text.remove_prefix(normal);
        if (text.empty()) {
            return whole;
        }
        if (const auto answer = starts.contain(text[0]) ? solver.solve(text) : std::nullopt) {
            whole += '\'' + answer->text + '\'';
            text.remove_prefix(answer->size);
            continue;
        }
        if (!useless.contain(text[0])) {
            whole += text[0];
        }
        text.remove_prefix(1);
    }
}

// Gives all texts that are in a script as Base64, each one in its own line.
std::string texts_in_base64(std::string_view script)
{
    constexpr Letters digits(base64_digits);
    std::string texts;
    while (true) {
        script.remove_prefix(digits.before_first_in(script));
        if (script.empty()) {
            return texts;
        }
        const std::string_view word = script.substr(0, digits.at_start_of(script));
        if (word.size() >= shortest_base64) {
            // The first letters are enough to see whether it's a text. Mostly, it's a picture or
            // a program, or only a long word.
            const auto start = from_base64(word.substr(0, enough_base64));
            if (is_readable(to_text(*start))) {
                texts += '\n' + to_text(*from_base64(word));
            }
        }
        script.remove_prefix(word.size());
    }
}

} // namespace

std::string readable_script(std::span<const std::uint8_t> script)
{
    const std::string text = to_text(script);
    const std::string whole = with_whole_words(text);
    std::string all = '\n' + text;
    if (whole != text) {
        all += '\n' + whole;
    }
    return all + texts_in_base64(whole);
}

} // namespace ice
