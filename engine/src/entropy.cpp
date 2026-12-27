// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/entropy.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <functional>
#include <numeric>

namespace ice {

void Entropy::add(std::span<const std::uint8_t> bytes) noexcept
{
    // Often, the same value comes several times in a row. The processor would have to finish
    // one count before it can go on with the next, so neighbours count in different tables.
    // That is about twice as fast.
    std::array<std::array<std::uint64_t, 256>, 4> tables{};
    std::size_t i = 0;
    for (; bytes.size() - i >= 4; i += 4) {
        ++tables[0][bytes[i]];
        ++tables[1][bytes[i + 1]];
        ++tables[2][bytes[i + 2]];
        ++tables[3][bytes[i + 3]];
    }
    for (; i < bytes.size(); ++i) {
        ++tables[0][bytes[i]];
    }
    for (const std::array<std::uint64_t, 256>& table : tables) {
        std::ranges::transform(counts_, table, counts_.begin(), std::plus());
    }
}

std::optional<double> Entropy::result() const noexcept
{
    const std::uint64_t total = std::accumulate(counts_.begin(), counts_.end(), std::uint64_t{0});
    if (total == 0) {
        return std::nullopt;
    }
    double entropy = 0;
    for (const std::uint64_t count : counts_) {
        if (count > 0) {
            const double share = static_cast<double>(count) / static_cast<double>(total);
            entropy -= share * std::log2(share);
        }
    }
    return std::clamp(entropy, 0.0, 8.0); // the computer rounds every step
}

} // namespace ice
