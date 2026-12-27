// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace ice {

// The contents of a file, wherever they are. A parser can read any part of them, in any order.
class Contents {
public:
    virtual ~Contents() = default;

    [[nodiscard]] virtual std::uint64_t size() const = 0;

    // Fills as much of `into` as there is from this place on, and gives how much that was.
    [[nodiscard]] virtual std::size_t read(std::uint64_t place, std::span<std::uint8_t> into) = 0;

protected:
    Contents() = default;
    Contents(const Contents&) = default;
    Contents& operator=(const Contents&) = default;
};

// For a file that is already in memory.
class MemoryContents final : public Contents {
public:
    explicit MemoryContents(std::span<const std::uint8_t> bytes) noexcept : bytes_(bytes) {}

    [[nodiscard]] std::uint64_t size() const override { return bytes_.size(); }

    [[nodiscard]] std::size_t read(std::uint64_t place, std::span<std::uint8_t> into) override
    {
        if (place >= bytes_.size()) {
            return 0;
        }
        const auto start = static_cast<std::size_t>(place);
        const std::size_t count = std::min(into.size(), bytes_.size() - start);
        std::ranges::copy(bytes_.subspan(start, count), into.begin());
        return count;
    }

private:
    std::span<const std::uint8_t> bytes_;
};

} // namespace ice
