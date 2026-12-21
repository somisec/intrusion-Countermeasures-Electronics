// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace ice {

// A SHA-256 hash: 32 bytes that identify the exact contents of a file.
using Sha256Digest = std::array<std::uint8_t, 32>;

// The hash as 64 lowercase hex characters, the form malware hash lists use.
[[nodiscard]] std::string to_hex(const Sha256Digest& digest);

} // namespace ice
