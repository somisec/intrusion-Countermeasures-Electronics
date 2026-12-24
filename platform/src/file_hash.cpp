// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_hash.h"

#include "open_file.h"
#include "sha256_stream.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace ice::platform {

Sha256Digest hash_file(const std::filesystem::path& path)
{
    OpenFile file = open_for_reading(path);
    std::vector<std::uint8_t> block(size_of_block);
    Sha256Stream sha256;
    while (const std::size_t count = file.read(block)) {
        sha256.update(std::span(block).first(count));
    }
    return sha256.finish();
}

Sha256Digest hash_bytes(std::span<const std::uint8_t> bytes)
{
    Sha256Stream sha256;
    sha256.update(bytes);
    return sha256.finish();
}

} // namespace ice::platform
