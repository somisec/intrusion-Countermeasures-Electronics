// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"

#include <cstdint>
#include <filesystem>
#include <span>

namespace ice::platform {

// Calculates the SHA-256 of a file with Windows' own cryptography (CNG). Other
// programs can keep using the file in the meantime.
// Throws WindowsError if the file can't be opened or read.
[[nodiscard]] Sha256Digest hash_file(const std::filesystem::path& path);

// The same for bytes that are already in the memory.
[[nodiscard]] Sha256Digest hash_bytes(std::span<const std::uint8_t> bytes);

} // namespace ice::platform
