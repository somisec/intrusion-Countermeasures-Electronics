// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/byte_io.h"

namespace ice {

void ByteWriter::number(std::uint64_t value, int size)
{
    for (int i = 0; i < size; ++i) {
        result_.push_back(static_cast<std::uint8_t>(value & 0xFF));
        value >>= 8;
    }
}

void ByteWriter::bytes(std::span<const std::uint8_t> data)
{
    result_.insert(result_.end(), data.begin(), data.end());
}

std::span<const std::uint8_t> ByteReader::bytes(std::size_t count)
{
    if (count > left_.size()) {
        throw DamagedData("the data ends too early");
    }
    const std::span<const std::uint8_t> taken = left_.first(count);
    left_ = left_.subspan(count);
    return taken;
}

std::uint64_t ByteReader::number(std::size_t size)
{
    std::uint64_t value = 0;
    int shift = 0;
    for (const std::uint8_t byte : bytes(size)) {
        value |= static_cast<std::uint64_t>(byte) << shift;
        shift += 8;
    }
    return value;
}

} // namespace ice
