// SPDX-License-Identifier: GPL-3.0-or-later
#include "command_text.h"

#include "base64.h"
#include "names.h"
#include "utf8.h"

#include <array>
#include <cstdint>

namespace ice {
namespace {

// So many letters with a sign between them that isn't needed, as in p^o^w^e^r.
constexpr int many_signs = 3;

// Nobody reads a longer one.
constexpr std::size_t longest_command_to_show = 300;

constexpr auto scrambled_parts = hidden_words("frombase64string", "[char[]]", "-bxor");
constexpr HiddenWord option_for_scrambled("encodedcommand");
constexpr HiddenWord option_for_window("windowstyle");
constexpr HiddenWord without_window("hidden");

// cmd.exe and PowerShell leave out these signs, so p^o^w^e^r and p`o`w`e`r are both power.
std::string without_useless_signs(std::string_view command)
{
    std::string text(command);
    std::erase_if(text, [](char c) { return c == '^' || c == '`'; });
    return text;
}

// There can be anything in the address of a web page. This only leaves its start, such as https://
std::string without_addresses(std::string_view text)
{
    constexpr std::string_view sign = "://";
    std::string result;
    while (!text.empty()) {
        const std::size_t place = text.find(sign);
        if (place == std::string_view::npos) {
            result += text;
            break;
        }
        result += text.substr(0, place + sign.size());
        text.remove_prefix(place + sign.size());
        text.remove_prefix(std::min(text.find_first_of(" \t\r\n\"'|<>);"), text.size()));
    }
    return result;
}

// PowerShell takes all of these in front of an option, and also two of them.
std::string_view without_dashes(std::string_view option)
{
    for (int i = 0; i < 2; ++i) {
        for (const std::string_view dash : {"-", "/", "\u2013", "\u2014", "\u2015"}) {
            if (option.starts_with(dash)) {
                option.remove_prefix(dash.size());
                break;
            }
        }
    }
    return option;
}

// Whether there are signs in the middle of words that cmd.exe or PowerShell leave out.
bool has_useless_signs(std::string_view command)
{
    int count = 0;
    for (std::size_t i = 1; i + 1 < command.size(); ++i) {
        const bool is_useless = command[i] == '^' || command[i] == '`' || command[i] == '"';
        // In /log"C:\a.txt", the quote has a reason.
        const bool starts_a_path = i + 2 < command.size() && command[i + 2] == ':';
        count +=
            is_useless && !starts_a_path && is_letter(command[i - 1]) && is_letter(command[i + 1])
                ? 1
                : 0;
    }
    return count >= many_signs;
}

// cmd.exe can take single letters out of a variable: %comspec:~4,1%. Harmless commands only do
// that with the date and the time, to give a file a name.
bool is_made_of_single_letters(std::string_view text)
{
    int count = 0;
    for (std::size_t at = text.find(":~"); at < text.size(); at = text.find(":~", at + 1)) {
        const std::string_view before = text.substr(0, at);
        count += before.ends_with("date") || before.ends_with("time") ? 0 : 1;
    }
    return count >= many_signs;
}

} // namespace

std::vector<std::string_view> parts_between(std::string_view text, std::string_view borders)
{
    std::vector<std::string_view> parts;
    while (!text.empty()) {
        const std::size_t end = std::min(text.find_first_of(borders), text.size());
        if (end > 0) {
            parts.push_back(text.substr(0, end));
        }
        text.remove_prefix(std::min(end + 1, text.size()));
    }
    return parts;
}

CommandText::CommandText(std::string_view command)
    : text_(without_addresses(in_small_letters(without_useless_signs(command)))),
      words_(parts_between(text_, " \t\r\n\v\f\"'(){}[];,&|<>=+"))
{
    names_.reserve(words_.size());
    for (const std::string_view word : words_) {
        // The last part of any other path is only the name of a folder or a file.
        const bool is_path = word.find_first_of("\\/") < word.size();
        names_.push_back(is_path && !word.ends_with(".exe") ? std::string(word)
                                                            : short_name_of(word));
    }
}

std::string to_show(std::string_view text)
{
    std::string line;
    for (const char c : text) {
        const bool is_blank = static_cast<unsigned char>(c) <= ' ' || c == '\x7F';
        if (!is_blank) {
            line += c;
        } else if (!line.empty() && line.back() != ' ') {
            line += ' ';
        }
    }
    if (line.size() > longest_command_to_show) {
        std::size_t end = longest_command_to_show;
        while ((static_cast<unsigned char>(line[end]) & 0xC0) == 0x80) {
            --end; // not in the middle of a character
        }
        line = line.substr(0, end) + "...";
    }
    return line;
}

std::optional<std::string> scrambled_for_powershell(std::string_view command)
{
    const std::string readable = without_useless_signs(command);
    const std::vector<std::string_view> words = parts_between(readable, " \t\r\n\v\f\"'");
    for (std::size_t i = 1; i < words.size(); ++i) {
        // The option can be as short as -e
        const std::string option = in_small_letters(without_dashes(words[i - 1]));
        if (option.empty() || option.size() == words[i - 1].size() ||
            (!option_for_scrambled.word().starts_with(option) && option != "ec")) {
            continue;
        }
        const std::optional<std::vector<std::uint8_t>> bytes = from_base64(words[i]);
        if (!bytes || bytes->size() < 6) {
            continue;
        }
        std::string text = utf8_from_utf16(*bytes);
        const auto readable_letters =
            std::ranges::count_if(text, [](char c) { return c >= ' ' && c <= '~'; });
        if (static_cast<std::size_t>(readable_letters) * 2 > text.size()) {
            return text;
        }
    }
    return std::nullopt;
}

bool hides_window_of_powershell(std::string_view command)
{
    // Both words can be as short as -w h, and instead of the second one, there can be a number.
    const std::string readable = without_useless_signs(command);
    const std::vector<std::string_view> words = parts_between(readable, " \t\r\n\v\f\"':");
    for (std::size_t i = 1; i < words.size(); ++i) {
        const std::string option = in_small_letters(without_dashes(words[i - 1]));
        const std::string value = in_small_letters(words[i]);
        if (!option.empty() && option.size() < words[i - 1].size() &&
            option_for_window.word().starts_with(option) &&
            (without_window.word().starts_with(value) || value == "1")) {
            return true;
        }
    }
    return false;
}

bool is_hard_to_read(std::string_view command, const CommandText& text)
{
    return has_useless_signs(command) || is_made_of_single_letters(text.text()) ||
           (text.has_word(names_of_powershell) && text.has_part(scrambled_parts));
}

} // namespace ice
