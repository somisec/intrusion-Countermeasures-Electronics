// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>

namespace ice {

// Measures how random some bytes are. If only one value occurs, the entropy is 0. If all 256
// occur equally often, it's 8, and then nobody can see a pattern in them.
//
// Code is at about 6, and texts are at 4 or 5. Compressed and encrypted data comes close to 8.
class Entropy {
public:
    void add(std::span<const std::uint8_t> bytes) noexcept;

    // Nothing if there were no bytes.
    [[nodiscard]] std::optional<double> result() const noexcept;

private:
    std::array<std::uint64_t, 256> counts_{}; // how often every value occurs
};

} // namespace ice
