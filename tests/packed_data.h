// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

// What is in the files in tests/packed. The README there has the same in Python.

[[nodiscard]] inline std::string read_packed_file(const std::string& name)
{
    std::ifstream input(std::filesystem::path(ICE_SOURCE_FOLDER) / "tests" / "packed" / name,
                        std::ios::binary);
    return {std::istreambuf_iterator<char>(input), {}};
}

// Always gives the same numbers.
class Numbers {
public:
    explicit Numbers(std::uint32_t start) : last_(start) {}
    std::uint32_t next()
    {
        last_ = (last_ * 1103515245 + 12345) & 0x7FFFFFFF;
        return last_ >> 8;
    }

private:
    std::uint32_t last_;
};

// Copies of something that came before, short and long ones, from near and from far, with a single
// byte after each of them.
[[nodiscard]] inline std::string many_copies(std::uint32_t count)
{
    Numbers numbers(3);
    std::string text = "a";
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto size = static_cast<std::uint32_t>(text.size());
        const std::size_t distance = numbers.next() % std::min(size, 2U << i % 15) + 1;
        for (std::uint32_t left = numbers.next() % (2U << i % 8) + 3; left > 0; --left) {
            text += text[text.size() - distance];
        }
        text += static_cast<char>((numbers.next() & 0xFF) >> i % 8);
    }
    return text;
}
