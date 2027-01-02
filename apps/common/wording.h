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

// For example "1.5 MB"
[[nodiscard]] std::string size_text(std::uint64_t bytes);

// A time in Windows' own unit, for example as 2026-12-24 15:05
[[nodiscard]] std::string local_time(std::uint64_t windows_time);

// The name of a file in an archive, ready to show to the user. If it's very long, only its end is
// left. The archive can call its files whatever it wants.
[[nodiscard]] std::string name_inside(std::string_view name);

// One reason for a verdict, with all of its lines. They are indented, because this belongs under
// the name of a file.
[[nodiscard]] std::string describe_reason(const ice::Reason& reason);

// The worst thing that ICE has found, in plain words.
[[nodiscard]] std::string worst_reason(const ice::ScanResult& result);

// What ICE found in a file and why, in a few lines without a line break at the end.
[[nodiscard]] std::string describe(const std::filesystem::path& path,
                                   const ice::ScanResult& result);
