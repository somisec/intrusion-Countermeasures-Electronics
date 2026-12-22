// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/hash_list.h"
#include "ice/platform/file_hash.h"
#include "ice/verdict.h"

#include <filesystem>

namespace ice::platform {

// Scans one file. If the file can't be read, the result says "error" with the
// reason, so nobody mistakes it for a clean file. If a list reports a genuine
// part of Windows, the finding is dismissed.
[[nodiscard]] ScanResult scan_file(FileHasher& hasher, const std::filesystem::path& path,
                                   const KnownFiles& known);

} // namespace ice::platform
