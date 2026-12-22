// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_hash.h"

#include "open_file.h"
#include "sha256_stream.h"

#include <cstddef>
#include <span>

namespace ice::platform {
namespace {

// Files are read in blocks of this size, so a huge file doesn't fill the memory.
constexpr std::size_t block_size = 1024 * 1024;

} // namespace

FileHasher::FileHasher() : block_(block_size) {}

Sha256Digest FileHasher::hash(const std::filesystem::path& path, const OnBlock& on_block)
{
    // Sharing everything means the scanner never blocks another program.
    OpenFile file(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  OPEN_EXISTING);

    Sha256Stream sha256;
    while (const std::size_t count = file.read(block_)) {
        const auto block = std::span(block_).first(count);
        sha256.update(block);
        if (on_block) {
            on_block(block);
        }
    }
    return sha256.finish();
}

Sha256Digest hash_file(const std::filesystem::path& path)
{
    return FileHasher().hash(path);
}

} // namespace ice::platform
