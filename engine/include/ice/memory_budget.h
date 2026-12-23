// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <utility>

namespace ice {

// A limit for the memory that several threads need together. Every thread says how
// much it needs before it takes the memory, and waits if there isn't enough left:
//
//     MemoryBudget budget(100);
//     const MemoryBudget::Share share = budget.take(60);
//
// The share goes back when it is destroyed. A thread must never ask for a second
// share while it has one, because two threads could then wait for each other forever.
class MemoryBudget {
public:
    class Share {
    public:
        Share() = default;
        Share(Share&& other) noexcept
            : budget_(std::exchange(other.budget_, nullptr)), bytes_(other.bytes_)
        {
        }
        Share& operator=(Share&& other) noexcept
        {
            std::swap(budget_, other.budget_);
            std::swap(bytes_, other.bytes_);
            return *this;
        }
        Share(const Share&) = delete;
        Share& operator=(const Share&) = delete;
        ~Share()
        {
            if (budget_ != nullptr) {
                budget_->give_back(bytes_);
            }
        }

    private:
        friend class MemoryBudget;
        Share(MemoryBudget* budget, std::size_t bytes) : budget_(budget), bytes_(bytes) {}

        MemoryBudget* budget_ = nullptr;
        std::size_t bytes_ = 0;
    };

    explicit MemoryBudget(std::size_t bytes) : left_(bytes), all_(bytes) {}

    // Waits until there is enough. Somebody who needs more than the whole budget
    // gets it when nobody else has a share.
    [[nodiscard]] Share take(std::size_t bytes)
    {
        const std::size_t needed = bytes < all_ ? bytes : all_;
        std::unique_lock lock(mutex_);
        got_some_back_.wait(lock, [this, needed] { return left_ >= needed; });
        left_ -= needed;
        return {this, needed};
    }

private:
    void give_back(std::size_t bytes) noexcept
    {
        {
            const std::scoped_lock lock(mutex_);
            left_ += bytes;
        }
        got_some_back_.notify_all();
    }

    std::mutex mutex_;
    std::condition_variable got_some_back_;
    std::size_t left_;
    std::size_t all_;
};

} // namespace ice
