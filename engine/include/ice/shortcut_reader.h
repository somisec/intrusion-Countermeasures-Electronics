// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/contents.h"
#include "ice/shortcut_info.h"

namespace ice {

// Reads a shortcut, as in Microsoft's description of the format, [MS-SHLLINK]. Throws DamagedData
// if it isn't one. If only a part of it makes no sense, there is nothing in the answer about that
// part.
[[nodiscard]] ShortcutInfo read_shortcut(Contents& contents);

} // namespace ice
