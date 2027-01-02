// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>

namespace ice {

// Passes items from one thread to others, like a counter in a shop: one side
// puts items down, the other side picks them up in the same order.
//
// It holds a limited number of items. When it is full, push() waits, so a fast
// producer can't fill the memory while the consumers are still busy.
template <typename T> class BoundedQueue {
public:
    explicit BoundedQueue(std::size_t limit) : limit_(limit)
    {
        if (limit == 0) {
            throw std::invalid_argument("a queue needs room for at least one item");
        }
    }

    // Adds an item, and waits while the queue is full.
    // Gives false if the queue is closed. The item is dropped then.
    bool push(T item)
    {
        std::unique_lock lock(mutex_);
        has_room_.wait(lock, [this] { return closed_ || items_.size() < limit_; });
        if (closed_) {
            return false;
        }
        items_.push_back(std::move(item));
        has_items_.notify_one();
        return true;
    }

    // Takes the oldest item, and waits while the queue is empty.
    // Gives nothing once the queue is closed and the last item is gone.
    [[nodiscard]] std::optional<T> pop()
    {
        std::unique_lock lock(mutex_);
        has_items_.wait(lock, [this] { return closed_ || !items_.empty(); });
        return take_first();
    }

    // The same, but it also gives nothing if the queue is still empty after this time.
    [[nodiscard]] std::optional<T> pop_within(std::chrono::milliseconds time)
    {
        std::unique_lock lock(mutex_);
        has_items_.wait_for(lock, time, [this] { return closed_ || !items_.empty(); });
        return take_first();
    }

    // Says that nothing more is coming, and wakes up every waiting thread.
    void close()
    {
        const std::scoped_lock lock(mutex_);
        closed_ = true;
        has_items_.notify_all();
        has_room_.notify_all();
    }

private:
    // Only call this while the lock is held.
    [[nodiscard]] std::optional<T> take_first()
    {
        if (items_.empty()) {
            return std::nullopt;
        }
        std::optional<T> item(std::move(items_.front()));
        items_.pop_front();
        has_room_.notify_one();
        return item;
    }

    const std::size_t limit_;

    std::mutex mutex_; // guards everything below
    std::condition_variable has_room_;
    std::condition_variable has_items_;
    std::deque<T> items_;
    bool closed_ = false;
};

} // namespace ice
