// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/file_type.h"

#include <filesystem>

namespace ice::platform {

// What a file is, judged by its first bytes. Throws WindowsError if it can't be read.
[[nodiscard]] FileType type_of_file(const std::filesystem::path& path);

} // namespace ice::platform
