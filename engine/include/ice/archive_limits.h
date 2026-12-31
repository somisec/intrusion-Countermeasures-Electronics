// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>

namespace ice {

// Somebody can make an archive that never ends, or that needs years to unpack. No normal one comes
// near these limits.
struct ArchiveLimits {
    // How much may come out of it, with all archives that are in there. A large archive may have
    // more in it, so the second number is for every byte of it.
    std::uint64_t bytes = 1024ULL * 1024 * 1024;
    std::uint64_t bytes_per_byte = 100;

    // An empty file takes time as well, about as much as this many bytes.
    std::uint64_t bytes_per_file = 8192;

    // An archive can be in an archive, and that one in another one.
    std::size_t depth = 8;

    // The methods from before 1993 need the whole file in memory. Files were small in those days.
    std::uint64_t bytes_of_old_file = 8ULL * 1024 * 1024;

    // The same for an archive with this size.
    [[nodiscard]] constexpr std::uint64_t most_bytes(std::uint64_t size) const noexcept
    {
        return bytes + bytes_per_byte * size;
    }
    [[nodiscard]] constexpr std::uint64_t most_files(std::uint64_t size) const noexcept
    {
        return most_bytes(size) / bytes_per_file;
    }
};

} // namespace ice
