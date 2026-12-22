// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/platform/text.h"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

// What ice reports back to scripts that call it.
enum class ExitCode : int {
    ok = 0,
    failed = 1,
    wrong_usage = 2,
    malware_found = 3,
    incomplete = 4, // nothing found, but some files couldn't be read
};

// The user typed something ice doesn't understand. what() says what to change.
class WrongUsage : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline void print_line(std::FILE* stream, std::string_view text)
{
    std::fwrite(text.data(), 1, text.size(), stream);
    std::fputc('\n', stream);
}

// Reads a whole number, or gives nothing if the text is anything else.
[[nodiscard]] inline std::optional<unsigned> to_number(std::wstring_view argument)
{
    const std::string text = ice::platform::to_utf8(argument);
    const char* const end = text.data() + text.size();

    unsigned number = 0;
    const auto [stopped_at, error] = std::from_chars(text.data(), end, number);
    if (error != std::errc{} || stopped_at != end) {
        return std::nullopt;
    }
    return number;
}

// 1234567 becomes 1,234,567
[[nodiscard]] inline std::string with_commas(std::uint64_t number)
{
    std::string text = std::to_string(number);
    for (std::size_t end = text.size(); end > 3;) {
        end -= 3;
        text.insert(end, 1, ',');
    }
    return text;
}

// "1 file" or "2 files"
[[nodiscard]] inline std::string count(std::uint64_t number, std::string_view one,
                                       std::string_view many)
{
    return std::format("{} {}", with_commas(number), number == 1 ? one : many);
}
