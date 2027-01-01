// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace ice {

// A word that ICE looks for because malware uses it. Other antivirus programs look for the same
// words, and could take ICE for malware. So the finished program only has them in disguise. The
// rules are hidden in the same way, see rules/embed_rules.cpp.
class HiddenWord {
public:
    // The compiler does this, so the real word never gets into the program.
    template <std::size_t size>
    consteval HiddenWord(const char (&word)[size]) : size_(size - 1) // without the zero at its end
    {
        static_assert(size - 1 <= longest);
        for (std::size_t i = 0; i < size_; ++i) {
            bytes_[i] = hidden(word[i]);
        }
    }

    [[nodiscard]] std::string word() const
    {
        std::string word(size_, '\0');
        for (std::size_t i = 0; i < size_; ++i) {
            word[i] = static_cast<char>(static_cast<std::uint8_t>((bytes_[i] - 73U) * 23U));
        }
        return word;
    }

    // Hides the other text instead of showing this word. That's also much faster.
    [[nodiscard]] bool operator==(std::string_view text) const
    {
        return text.size() == size_ &&
               std::ranges::equal(text, std::span(bytes_).first(size_), {}, hidden);
    }

private:
    static constexpr std::uint8_t hidden(char letter)
    {
        return static_cast<std::uint8_t>(static_cast<std::uint8_t>(letter) * 167U + 73U);
    }

    static constexpr std::size_t longest = 31;
    std::array<std::uint8_t, longest> bytes_{};
    std::uint8_t size_;
};

// The same for a whole list: hidden_words("one", "two")
template <std::size_t... sizes>
[[nodiscard]] consteval std::array<HiddenWord, sizeof...(sizes)>
hidden_words(const char (&... words)[sizes])
{
    return {HiddenWord(words)...};
}

[[nodiscard]] bool is_one_of(std::string_view text, const auto& hidden_words)
{
    return std::ranges::any_of(hidden_words,
                               [text](const HiddenWord& word) { return word == text; });
}

} // namespace ice
