// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/bounded_queue.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

using ice::BoundedQueue;

TEST(BoundedQueue, HandsItemsOutInTheSameOrder)
{
    BoundedQueue<int> queue(3);
    queue.push(1);
    queue.push(2);
    queue.push(3);

    EXPECT_EQ(queue.pop(), 1);
    EXPECT_EQ(queue.pop(), 2);
    EXPECT_EQ(queue.pop(), 3);
}

TEST(BoundedQueue, GivesOutTheLastItemsAfterClosing)
{
    BoundedQueue<int> queue(3);
    queue.push(1);
    queue.close();

    EXPECT_FALSE(queue.push(2));
    EXPECT_EQ(queue.pop(), 1);
    EXPECT_EQ(queue.pop(), std::nullopt);
}

TEST(BoundedQueue, NeedsRoomForAtLeastOneItem)
{
    EXPECT_THROW(BoundedQueue<int>(0), std::invalid_argument);
}

TEST(BoundedQueue, WaitsWhileItIsFull)
{
    BoundedQueue<int> queue(2);
    std::atomic<int> pushed = 0;
    std::jthread producer([&] {
        for (int i = 0; i < 3; ++i) {
            queue.push(i);
            ++pushed;
        }
    });

    while (pushed < 2) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_EQ(pushed, 2); // the third push is still waiting

    EXPECT_EQ(queue.pop(), 0);
    producer.join();
    EXPECT_EQ(pushed, 3);
}

TEST(BoundedQueue, DoesNotWaitForever)
{
    BoundedQueue<int> queue(1);
    EXPECT_EQ(queue.pop_within(std::chrono::milliseconds(20)), std::nullopt);

    std::jthread producer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        queue.push(1);
    });
    EXPECT_EQ(queue.pop_within(std::chrono::minutes(1)), 1);
    queue.push(2); // the last one has made room
    EXPECT_EQ(queue.pop_within(std::chrono::milliseconds(0)), 2);

    queue.close();
    EXPECT_EQ(queue.pop_within(std::chrono::minutes(1)), std::nullopt);
}

// If closing didn't wake them up, this test would never end.
TEST(BoundedQueue, ClosingWakesUpEveryWaitingThread)
{
    BoundedQueue<int> empty(1);
    BoundedQueue<int> full(1);
    full.push(1);

    std::vector<std::jthread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&] { EXPECT_EQ(empty.pop(), std::nullopt); });
        threads.emplace_back([&] { EXPECT_FALSE(full.push(2)); });
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    empty.close();
    full.close();
}

TEST(BoundedQueue, LosesAndDoublesNothingBetweenManyThreads)
{
    constexpr int producers = 4;
    constexpr int items_each = 5000;

    BoundedQueue<int> queue(16);
    std::vector<std::vector<int>> taken(4); // every consumer has its own list
    {
        std::vector<std::jthread> consumers;
        for (std::vector<int>& mine : taken) {
            consumers.emplace_back([&queue, &mine] {
                while (const std::optional<int> item = queue.pop()) {
                    mine.push_back(*item);
                }
            });
        }
        {
            std::vector<std::jthread> threads;
            for (int p = 0; p < producers; ++p) {
                threads.emplace_back([&queue, p] {
                    for (int i = 0; i < items_each; ++i) {
                        queue.push(p * items_each + i);
                    }
                });
            }
        } // waits until everything has been pushed
        queue.close();
    } // waits until everything has been taken

    std::vector<int> all;
    for (const std::vector<int>& mine : taken) {
        all.insert(all.end(), mine.begin(), mine.end());
    }
    std::sort(all.begin(), all.end());

    ASSERT_EQ(all.size(), static_cast<std::size_t>(producers * items_each));
    for (int i = 0; i < producers * items_each; ++i) {
        ASSERT_EQ(all[static_cast<std::size_t>(i)], i);
    }
}

} // namespace
