// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace ice {

// The bytes don't make sense: a file is damaged, or someone changed it.
class DamagedData : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Builds a block of bytes piece by piece. Numbers are stored with their lowest
// byte first, the way Windows does it too.
class ByteWriter {
public:
    void number16(std::uint16_t value) { number(value, 2); }
    void number32(std::uint32_t value) { number(value, 4); }
    void number64(std::uint64_t value) { number(value, 8); }
    void bytes(std::span<const std::uint8_t> data);

    [[nodiscard]] const std::vector<std::uint8_t>& result() const noexcept { return result_; }

private:
    void number(std::uint64_t value, int size);

    std::vector<std::uint8_t> result_;
};

// Takes such a block apart again. It never trusts the data: every read first
// checks that enough bytes are left, and throws DamagedData if not.
class ByteReader {
public:
    explicit ByteReader(std::span<const std::uint8_t> data) noexcept : left_(data) {}

    [[nodiscard]] std::uint16_t number16() { return static_cast<std::uint16_t>(number(2)); }
    [[nodiscard]] std::uint32_t number32() { return static_cast<std::uint32_t>(number(4)); }
    [[nodiscard]] std::uint64_t number64() { return number(8); }
    [[nodiscard]] std::span<const std::uint8_t> bytes(std::size_t count);
    void skip(std::size_t count) { static_cast<void>(bytes(count)); }

    [[nodiscard]] std::size_t bytes_left() const noexcept { return left_.size(); }

private:
    [[nodiscard]] std::uint64_t number(std::size_t size);

    std::span<const std::uint8_t> left_;
};

} // namespace ice
