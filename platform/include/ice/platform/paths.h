// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace ice::platform {

// The full path with \\?\ in front, for example \\?\C:\Users\me\file.txt.
// That lifts Windows' old limit of 260 characters, and it opens names exactly
// as they are on disk. Malware can hide behind both.
[[nodiscard]] std::filesystem::path to_long_path(const std::filesystem::path& path);

// A path as text for the user, without the prefix that to_long_path adds.
// Invisible characters become U+FFFD, because malware uses them to disguise a
// name: one of them makes "photo\u202Egpj.exe" look like "photoexe.jpg".
[[nodiscard]] std::string to_display(const std::filesystem::path& path);

// Whether a path is this folder, or something in it. Windows doesn't tell capitals from
// small letters, so this doesn't either.
[[nodiscard]] bool is_inside(const std::filesystem::path& path,
                             const std::filesystem::path& folder);

// Where ICE keeps its own files for the current user: %LOCALAPPDATA%\ICE
[[nodiscard]] std::filesystem::path user_data_folder();

// Where the current user keeps their files. Normally, that's one folder such as
// C:\Users\me, and everything is somewhere in it. But people can move their Downloads
// or Documents to another drive, and then those come after it.
[[nodiscard]] std::vector<std::filesystem::path> user_folders();

} // namespace ice::platform
