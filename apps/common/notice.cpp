// SPDX-License-Identifier: GPL-3.0-or-later
#include "notice.h"

#include <cstddef>

namespace {

constexpr auto time_until_it_is_news_again = std::chrono::minutes(1);

// After that, ICE starts to repeat itself, but it doesn't fill the memory.
constexpr std::size_t most_items = 10'000;

} // namespace

bool RepeatFilter::is_news(const ice::Sha256Digest& id, bool was_blocked, Clock::time_point now)
{
    if (told_.size() >= most_items) {
        told_.clear();
    }
    const auto [told, is_new] = told_.try_emplace(id, now);
    const bool is_soon = now - told->second < time_until_it_is_news_again;
    if (!is_new && (!was_blocked || is_soon)) {
        return false;
    }
    told->second = now;
    return true;
}
