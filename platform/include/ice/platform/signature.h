// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"
#include "ice/signature_info.h"

#include <filesystem>

namespace ice::platform {

// Asks Windows about the digital signature of a file. It finds the ones inside the file, and
// those in Windows' catalogs.
//
// `expected` is the hash from the scan. If the contents are different by now, or if anything
// goes wrong, the answer is that there is no signature. So a problem can't make a file look
// safe.
//
// This never goes online. It takes far longer than looking up a hash, so only use it for a file
// that a scan reports, or that the user asks about.
[[nodiscard]] SignatureInfo signature_of(const std::filesystem::path& path,
                                         const Sha256Digest& expected) noexcept;

// Whether a file is a genuine part of Windows: Microsoft signed it as one, and
// nobody has changed it since. Its name and its place don't matter.
[[nodiscard]] bool is_part_of_windows(const std::filesystem::path& path,
                                      const Sha256Digest& expected) noexcept;

} // namespace ice::platform
