// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ice {

// A SHA-256 hash: 32 bytes that identify the exact contents of a file.
using Sha256Digest = std::array<std::uint8_t, 32>;

// The hash as 64 lowercase hex characters, the form malware hash lists use.
[[nodiscard]] std::string to_hex(const Sha256Digest& digest);

// The opposite: reads 64 hex characters, in lowercase or capitals.
// Gives nothing back if the text is anything else.
[[nodiscard]] std::optional<Sha256Digest> parse_sha256(std::string_view text);

} // namespace ice
