// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"

#include <filesystem>

namespace ice::platform {

// Whether a file is a genuine part of Windows: Microsoft signed it as one, and
// nobody has changed it since. Its name and its place don't matter.
//
// `expected` is the hash from the scan. If the contents are different by now,
// the answer is no. It is also no when anything goes wrong, so a problem can't
// make a file look safe.
//
// This never goes online. It takes far longer than looking up a hash, so only
// use it for a file that a scan reports.
[[nodiscard]] bool is_part_of_windows(const std::filesystem::path& path,
                                      const Sha256Digest& expected) noexcept;

} // namespace ice::platform
