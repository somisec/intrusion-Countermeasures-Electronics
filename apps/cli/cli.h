// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdio>
#include <string_view>

// What ice reports back to scripts that call it.
enum class ExitCode : int {
    ok = 0,
    failed = 1,
    wrong_usage = 2,
    malware_found = 3,
    incomplete = 4, // nothing found, but ICE couldn't check everything
};

inline void print_line(std::FILE* stream, std::string_view text)
{
    std::fwrite(text.data(), 1, text.size(), stream);
    std::fputc('\n', stream);
}
