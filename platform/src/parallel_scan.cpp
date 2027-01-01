// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/parallel_scan.h"

#include "ice/bounded_queue.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <exception>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

namespace ice::platform {
namespace {

// Enough to keep the threads busy while the walk opens the next folder.
constexpr std::size_t queue_size = 256;

// Closes the queue at the end of the scope, also when an exception is thrown.
// Without that, the threads would wait for more files forever.
class CloseAtTheEnd {
public:
    explicit CloseAtTheEnd(BoundedQueue<FoundFile>& queue) noexcept : queue_(queue) {}
    ~CloseAtTheEnd() { queue_.close(); }

    CloseAtTheEnd(const CloseAtTheEnd&) = delete;
    CloseAtTheEnd& operator=(const CloseAtTheEnd&) = delete;

private:
    BoundedQueue<FoundFile>& queue_;
};

} // namespace

void scan_files(FileWalker& files, const Knowledge& knowledge, ScanWorkers& workers,
                unsigned thread_count, const OnResult& on_result, CheckedFiles* checked)
{
    BoundedQueue<FoundFile> waiting(queue_size);
    std::mutex one_at_a_time; // guards on_result and `problem`
    std::exception_ptr problem;

    // Every thread runs this until there are no files left.
    const auto work = [&] {
        try {
            FileScanner scanner(knowledge, workers, checked);
            while (const std::optional<FoundFile> file = waiting.pop()) {
                const ScanResult result = scanner.scan(file->path);
                const std::scoped_lock lock(one_at_a_time);
                on_result(*file, result);
            }
        } catch (...) {
            // An exception that leaves a thread ends the whole program, so it
            // is kept here and thrown again when all threads are done.
            waiting.close();
            const std::scoped_lock lock(one_at_a_time);
            if (!problem) {
                problem = std::current_exception();
            }
        }
    };

    {
        // C++ cleans up in reverse order: first the queue is closed, and then
        // `threads` waits until every thread has finished.
        std::vector<std::jthread> threads;
        const CloseAtTheEnd close_at_the_end(waiting);

        for (unsigned i = 0; i < std::max(thread_count, 1U); ++i) {
            threads.emplace_back(work);
        }
        while (std::optional<FoundFile> file = files.next()) {
            if (!waiting.push(std::move(*file))) {
                break; // a thread ran into a problem and closed the queue
            }
        }
    }

    if (problem) {
        std::rethrow_exception(problem);
    }
}

std::vector<FileDetails> inspect_files(const std::vector<std::filesystem::path>& files,
                                       const Knowledge& knowledge, ScanWorkers& workers,
                                       unsigned thread_count, const std::function<void()>& on_file)
{
    std::vector<FileDetails> answers(files.size());
    std::atomic<std::size_t> next = 0;
    std::mutex one_at_a_time; // for on_file() and `problem`
    std::exception_ptr problem;
    const auto work = [&] {
        try {
            FileScanner scanner(knowledge, workers);
            for (std::size_t i = next++; i < files.size(); i = next++) {
                answers[i] = scanner.inspect(files[i], false);
                const std::scoped_lock lock(one_at_a_time);
                on_file();
            }
        } catch (...) {
            next = files.size(); // the others can stop as well
            const std::scoped_lock lock(one_at_a_time);
            problem = std::current_exception();
        }
    };
    {
        std::vector<std::jthread> threads;
        const std::size_t count = std::min<std::size_t>(std::max(thread_count, 1U), files.size());
        for (std::size_t i = 0; i < count; ++i) {
            threads.emplace_back(work);
        }
    }
    if (problem) {
        std::rethrow_exception(problem);
    }
    return answers;
}

unsigned default_thread_count()
{
    // The function gives 0 if it can't tell.
    return std::max(std::thread::hardware_concurrency(), 1U);
}

} // namespace ice::platform
