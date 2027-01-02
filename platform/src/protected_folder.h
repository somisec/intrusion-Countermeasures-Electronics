// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string_view>
#include <vector>

namespace ice::platform {

// Some parts of ICE run inside of other programs, or with a right that others don't have. They have
// to be in a folder where only an administrator can replace them. So ICE has one in Program Files,
// but only while it needs it.
[[nodiscard]] std::filesystem::path protected_folder();

// The whole file. Throws WindowsError if that doesn't work.
[[nodiscard]] std::vector<std::uint8_t> contents_of(const std::filesystem::path& file);

// Makes the folder if there is none, and puts a file into it. Throws WindowsError.
void write_to_protected_folder(const std::filesystem::path& name,
                               std::span<const std::uint8_t> contents);

// Deletes all files in it that have this in their names, except for these. If a file is still in
// use, Windows deletes it with the next restart. The folder goes with the last file.
void delete_from_protected_folder(std::wstring_view part_of_name,
                                  std::span<const std::filesystem::path> except = {});

} // namespace ice::platform
