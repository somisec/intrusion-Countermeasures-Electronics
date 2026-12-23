// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/memory_budget.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <thread>
#include <utility>
#include <vector>

namespace {

using ice::MemoryBudget;

TEST(MemoryBudget, NeverGivesOutMoreThanThereIs)
{
    MemoryBudget budget(100);
    std::atomic<std::size_t> used = 0;
    std::atomic<std::size_t> most = 0;
    {
        std::vector<std::jthread> threads;
        for (std::size_t i = 0; i < 8; ++i) {
            threads.emplace_back([&, i] {
                for (std::size_t k = 0; k < 2'000; ++k) {
                    const std::size_t bytes = (i * 7 + k * 13) % 60;
                    const MemoryBudget::Share share = budget.take(bytes);
                    const std::size_t now = used += bytes;
                    for (std::size_t old = most;
                         now > old && !most.compare_exchange_weak(old, now);) {
                    }
                    used -= bytes;
                }
            });
        }
    }
    EXPECT_LE(most, 100U);
}

TEST(MemoryBudget, GetsEveryShareBack)
{
    MemoryBudget budget(100);
    {
        MemoryBudget::Share share = budget.take(100);
        MemoryBudget::Share same = std::move(share);
        same = {};
    }
    // These would wait forever if something was still missing.
    static_cast<void>(budget.take(100));
    static_cast<void>(budget.take(100));
}

TEST(MemoryBudget, StillServesSomebodyWhoNeedsMoreThanEverything)
{
    MemoryBudget budget(100);
    static_cast<void>(budget.take(5'000));
    static_cast<void>(budget.take(100));
}

} // namespace
