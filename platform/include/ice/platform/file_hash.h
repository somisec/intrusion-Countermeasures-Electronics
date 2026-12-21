// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"

#include <cstdint>
#include <filesystem>
#include <vector>

namespace ice::platform {

// Calculates the SHA-256 of files with Windows' own cryptography (CNG).
// One FileHasher can do many files after each other. It keeps its memory
// between files, which saves a lot of time on small ones.
class FileHasher {
public:
    FileHasher();

    // Other programs can keep using the file in the meantime.
    // Throws WindowsError if the file can't be opened or read.
    [[nodiscard]] Sha256Digest hash(const std::filesystem::path& path);

private:
    std::vector<std::uint8_t> block_;
};

// The same for a single file.
[[nodiscard]] Sha256Digest hash_file(const std::filesystem::path& path);

} // namespace ice::platform
