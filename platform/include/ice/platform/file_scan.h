// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/hash_list.h"
#include "ice/platform/file_hash.h"
#include "ice/verdict.h"

#include <filesystem>
#include <span>

namespace ice::platform {

// Scans one file. If the file can't be read, the result says "error" with the
// reason, so nobody mistakes it for a clean file.
[[nodiscard]] ScanResult scan_file(FileHasher& hasher, const std::filesystem::path& path,
                                   std::span<const HashList> lists);

} // namespace ice::platform
