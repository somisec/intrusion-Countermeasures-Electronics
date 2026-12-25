// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/file_type.h"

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
// a file without its folder, in UTF-8.
[[nodiscard]] std::string misleading_name(FileType type, std::string_view name);

} // namespace ice
