// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/entropy.h"

#include <algorithm>
#include <cmath>
#include <numeric>

namespace ice {

void Entropy::add(std::span<const std::uint8_t> bytes) noexcept
{
    for (const std::uint8_t byte : bytes) {
        ++counts_[byte];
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
