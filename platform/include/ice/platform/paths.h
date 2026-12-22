// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <filesystem>
#include <string>

namespace ice::platform {

// The full path with \\?\ in front, for example \\?\C:\Users\me\file.txt.
// That lifts Windows' old limit of 260 characters, and it opens names exactly
// as they are on disk. Malware can hide behind both.
[[nodiscard]] std::filesystem::path to_long_path(const std::filesystem::path& path);

// A path as text for the user, without the prefix that to_long_path adds.
// Invisible characters become U+FFFD, because malware uses them to disguise a
// name: one of them makes "photo\u202Egpj.exe" look like "photoexe.jpg".
[[nodiscard]] std::string to_display(const std::filesystem::path& path);

// Where ICE keeps its own files for the current user: %LOCALAPPDATA%\ICE
[[nodiscard]] std::filesystem::path user_data_folder();

} // namespace ice::platform
