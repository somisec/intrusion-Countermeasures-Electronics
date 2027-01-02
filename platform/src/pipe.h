// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "unique_handle.h"

#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <vector>

namespace ice::platform {

// The other end of a pipe is closed, most likely because the other program has ended. The text
// is about that program: "it has ended".
class PipeClosed : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// The other program has said nothing for too long, or ICE doesn't want to wait any longer.
class PipeSilent : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// How long to wait for another program. If there are several pipes to it, they all share one
// of these. While the program is busy with one of them, the others may have to wait.
class Patience {
public:
    explicit Patience(std::chrono::milliseconds longest_silence)
        : longest_silence_(static_cast<DWORD>(longest_silence.count()))
    {
    }

    // Waits for as long as it takes, but only until somebody sets this event.
    explicit Patience(HANDLE stop) : longest_silence_(INFINITE), stop_(stop) {}

    // The program has said something.
    void got_an_answer() noexcept { ++answers_; }

    // Waits for an event. Gives false if the program has said nothing for too long, on none
    // of the pipes, or if it's time to stop.
    [[nodiscard]] bool wait_for(HANDLE event) const noexcept;

private:
    DWORD longest_silence_;
    HANDLE stop_ = nullptr;
    std::atomic<std::uint64_t> answers_ = 0;
};

// One end of a pipe to another program. Every message arrives in one piece. Only one thread
// may use it at a time.
class Pipe {
public:
    // `handle` comes from make_pipe(). Without `patience`, it waits forever. If the other program
    // sends a message that is larger than `largest_message`, that's as good as no pipe at all.
    Pipe(UniqueHandle handle, std::size_t largest_message,
         std::shared_ptr<Patience> patience = nullptr);

    // Both throw PipeClosed or PipeSilent. After that, the pipe is of no use anymore.
    void send(std::span<const std::uint8_t> message);
    [[nodiscard]] std::vector<std::uint8_t> receive();

private:
    void read_until(std::size_t size);
    [[nodiscard]] std::size_t finish(BOOL done, OVERLAPPED& operation);

    UniqueHandle handle_;
    UniqueHandle something_happened_;
    std::size_t largest_message_;
    std::shared_ptr<Patience> patience_;
    std::vector<std::uint8_t> unread_;
};

struct PipeEnds {
    UniqueHandle ours;
    UniqueHandle theirs;
};

// Waits until another program opens the other end of a pipe with a name. Gives false if somebody
// sets the event `stop` before that.
[[nodiscard]] bool wait_for_other_end(HANDLE pipe, HANDLE stop);

// Makes a pipe that works in both directions. If `for_new_program` is true, a program that
// ICE starts next can get the other end. Throws WindowsError if there is a problem.
[[nodiscard]] PipeEnds make_pipe(bool for_new_program);

} // namespace ice::platform
