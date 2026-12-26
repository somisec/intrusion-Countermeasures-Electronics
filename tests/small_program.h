// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <string>

// The start of a Windows program, with the two marks that make it one. There's no code in it,
// so it can't do anything.
inline std::string small_program()
{
    constexpr std::size_t real_start = 0x80;
    std::string program(real_start + 4, '\0');
    program.replace(0, 2, "MZ");
    program[0x3C] = static_cast<char>(real_start);
    program.replace(real_start, 2, "PE");
    return program;
}
