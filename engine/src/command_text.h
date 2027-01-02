// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/command_line.h"
#include "ice/hidden_word.h"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ice {

// What everything needs that looks for attacks in commands.

[[nodiscard]] inline bool is_letter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

[[nodiscard]] inline bool has(std::string_view text, std::string_view part)
{
    return text.find(part) != std::string_view::npos;
}

// The parts of a text between all of these characters.
[[nodiscard]] std::vector<std::string_view> parts_between(std::string_view text,
                                                          std::string_view borders);

// A command in a form that makes it easy to find something in it: in small letters, without signs
// that change nothing, and without addresses of web pages.
class CommandText {
public:
    explicit CommandText(std::string_view command);
    CommandText(const CommandText&) = delete; // the words are a part of the text
    CommandText& operator=(const CommandText&) = delete;

    [[nodiscard]] const std::string& text() const noexcept { return text_; }
    [[nodiscard]] const std::vector<std::string_view>& words() const noexcept { return words_; }

    // Where the first one of these is. At the end, if there is none.
    [[nodiscard]] std::size_t place_of_part(const auto& parts) const
    {
        std::size_t first = text_.size();
        for (const HiddenWord& part : parts) {
            first = std::min(first, text_.find(part.word()));
        }
        return first;
    }

    // The same for whole words. For a program, that's its name without the folder.
    [[nodiscard]] std::size_t place_of_word(const auto& words) const
    {
        for (std::size_t i = 0; i < words_.size(); ++i) {
            if (is_one_of(names_[i], words)) {
                return static_cast<std::size_t>(words_[i].data() - text_.data());
            }
        }
        return text_.size();
    }

    // Whether there is at least one of them.
    [[nodiscard]] bool has_part(const auto& parts) const
    {
        return place_of_part(parts) < text_.size();
    }
    [[nodiscard]] bool has_word(const auto& words) const
    {
        return place_of_word(words) < text_.size();
    }

    // Whether all of them are there.
    [[nodiscard]] bool has_every_part(const auto& parts) const
    {
        return std::ranges::all_of(
            parts, [this](const HiddenWord& part) { return has(text_, part.word()); });
    }
    [[nodiscard]] bool has_every_word(const auto& words) const
    {
        return std::ranges::all_of(words, [this](const HiddenWord& word) {
            return std::ranges::find(names_, word.word()) != names_.end();
        });
    }

private:
    std::string text_;
    std::vector<std::string_view> words_;
    std::vector<std::string> names_; // of the same words, if they are programs
};

// A short text in one line, without anything that could do harm in a terminal.
[[nodiscard]] std::string to_show(std::string_view text);

// PowerShell can get its command as Base64. Gives the real one in full, or nothing if it isn't like
// that.
[[nodiscard]] std::optional<std::string> scrambled_for_powershell(std::string_view command);

// Whether PowerShell should work without a window.
[[nodiscard]] bool hides_window_of_powershell(std::string_view command);

// Whether a command is written in a strange way, so that nobody can read it.
[[nodiscard]] bool is_hard_to_read(std::string_view command, const CommandText& text);

// The programs that are called PowerShell.
inline constexpr auto names_of_powershell = hidden_words("powershell", "pwsh");

} // namespace ice
