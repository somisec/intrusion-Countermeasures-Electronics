// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <windows.h>
// This one only works after windows.h.
#include <shlobj.h>

#include <filesystem>

namespace ice::platform {

// One of the folders that Windows knows by a name. Empty if it doesn't exist.
[[nodiscard]] std::filesystem::path known_folder(const KNOWNFOLDERID& id);

} // namespace ice::platform
