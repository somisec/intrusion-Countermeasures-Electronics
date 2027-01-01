// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/file_type.h"
#include "ice/scan_messages.h"

#include <string>
#include <string_view>

namespace ice {

// Attackers like to give a program the name of something harmless. This knows three tricks:
//
//   photo.jpg         It's really a program. A double-click doesn't start it, but another
//                     program can.
//   invoice.pdf.exe   Windows normally doesn't show the last part, so people see invoice.pdf.
//   photo_*gpj.exe    Where the star is, there's an invisible character that turns the rest of
//                     the name around. People see photo_exe.jpg.
//
// Says in plain words what is wrong with a name, or gives an empty text. `name` is the name of
// a file without its folder, in UTF-8. If a program is an archive as well, it may be called .zip.
[[nodiscard]] std::string misleading_name(FileType type, std::string_view name,
                                          bool is_archive = false);

// The same for everything that the worker says about a file. It also knows a fourth trick:
//
//   invoice.pdf.lnk   Windows never shows the last part, so people see invoice.pdf. But a shortcut
//                     can run any command.
[[nodiscard]] std::string misleading_name(const FileReport& report, std::string_view name);

// What the file should be, if its name is all that ICE has. That's only for files that nobody can
// look into, such as one with a password.
[[nodiscard]] FileType type_from_name(std::string_view name);

// The name of a file in an archive, without the folders and archives around it.
[[nodiscard]] std::string_view last_name_of(std::string_view path);

} // namespace ice
