// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/verdict.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

// 1234567 becomes 1,234,567
[[nodiscard]] std::string with_commas(std::uint64_t number);

// "1 file" or "2 files"
[[nodiscard]] std::string count(std::uint64_t number, std::string_view one, std::string_view many);

// A time in Windows' own unit, for example as 2026-12-24 15:05
[[nodiscard]] std::string local_time(std::uint64_t windows_time);

// What ICE found in a file and why, in a few lines without a line break at the end.
[[nodiscard]] std::string describe(const std::filesystem::path& path,
                                   const ice::ScanResult& result);
