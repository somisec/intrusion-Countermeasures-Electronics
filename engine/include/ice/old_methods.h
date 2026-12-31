// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/inflate.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ice {

// Before DEFLATE came out in 1993, ZIP files had other methods. Nobody uses them anymore, but
// Windows still unpacks them. So somebody could hide something from a scanner that only knows
// today's methods.
//
// The data doesn't say where it ends, so `size` has to come from the archive. If there is less in
// the result, the data makes no sense from there on, or it ends too early.

// Methods 2 to 5. They only differ in how far a copy can go back, and that's the factor from 1
// to 4.
[[nodiscard]] std::vector<std::uint8_t> unpack_reduced(ByteStream& packed, std::size_t size,
                                                       unsigned factor);

// Method 1
[[nodiscard]] std::vector<std::uint8_t> unpack_shrunk(ByteStream& packed, std::size_t size);

// Method 6. The archive also says which of two variants it is, twice.
[[nodiscard]] std::vector<std::uint8_t> unpack_imploded(ByteStream& packed, std::size_t size,
                                                        bool has_large_window,
                                                        bool has_codes_for_bytes);

} // namespace ice
