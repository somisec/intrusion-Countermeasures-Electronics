// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "unique_handle.h"

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace ice::platform {

// How ice-amsi.dll asks ICE in the background about a script. Both of them use this file. The DLL
// runs inside of other programs, so it has hardly anything else from ICE in it, and every wait has
// an end.

// Every question starts with this number. The DLL stays where it is when somebody gets a new
// version of ICE, so the two can be of a different age. The number has to change with everything
// below.
inline constexpr std::uint32_t version_of_questions = 1;

// This comes next. Then there is the name of the program, the name of the script and the script
// itself, exactly as the program has them in its memory. All sizes are in bytes.
struct ScriptQuestion {
    std::uint32_t size_of_program = 0;
    std::uint32_t size_of_name = 0;
    std::uint32_t size_of_script = 0;
    std::uint32_t is_cut = 0; // 1 if the script is even larger, and this is only its start
};

// And this is all that ICE says.
enum class ScriptAnswer : std::uint8_t { go_on = 1, block = 2 };

// In bytes. PowerShell itself needs minutes for a script of this size.
inline constexpr std::uint32_t largest_script = 128 * 1024 * 1024;
inline constexpr std::uint32_t longest_name = 64 * 1024;

// Every user has an ICE of their own, and it runs with the rights of this user.
[[nodiscard]] inline std::wstring script_pipe_of(const std::wstring& user)
{
    return L"\\\\.\\pipe\\ICE scripts " + user;
}

// One end of the pipe, with a clock. Whatever the other side does, nobody waits for it any longer
// than until the deadline.
class TimedPipe {
public:
    // The pipe has to be open for overlapped operations. The deadline is a time of
    // GetTickCount64().
    TimedPipe(UniqueHandle pipe, ULONGLONG deadline)
        : pipe_(std::move(pipe)), event_(CreateEventW(nullptr, TRUE, FALSE, nullptr)),
          deadline_(deadline)
    {
    }

    // Both only give true if all of it has arrived. Otherwise, the other side has closed the pipe,
    // or the time is up.
    [[nodiscard]] bool read(void* data, std::size_t size)
    {
        return transfer(size, [this, data](std::size_t place, DWORD count, OVERLAPPED& operation) {
            return ReadFile(pipe_.get(), static_cast<std::byte*>(data) + place, count, nullptr,
                            &operation);
        });
    }
    [[nodiscard]] bool write(const void* data, std::size_t size)
    {
        return transfer(size, [this, data](std::size_t place, DWORD count, OVERLAPPED& operation) {
            return WriteFile(pipe_.get(), static_cast<const std::byte*>(data) + place, count,
                             nullptr, &operation);
        });
    }

    [[nodiscard]] bool is_too_late() const noexcept { return is_too_late_; }

private:
    template <typename Start> bool transfer(std::size_t size, Start start)
    {
        constexpr std::size_t most_at_once = 1024 * 1024;
        for (std::size_t done = 0; done < size;) {
            OVERLAPPED operation{};
            operation.hEvent = event_.get();
            if (!start(done, static_cast<DWORD>(std::min(size - done, most_at_once)), operation) &&
                GetLastError() != ERROR_IO_PENDING) {
                return false;
            }
            const ULONGLONG now = GetTickCount64();
            const auto left = static_cast<DWORD>(deadline_ - std::min(now, deadline_));
            DWORD count = 0;
            if (WaitForSingleObject(event_.get(), left) != WAIT_OBJECT_0) {
                // Until the operation is really over, Windows still uses the memory for it.
                is_too_late_ = true;
                CancelIoEx(pipe_.get(), &operation);
                GetOverlappedResult(pipe_.get(), &operation, &count, TRUE);
                return false;
            }
            if (!GetOverlappedResult(pipe_.get(), &operation, &count, FALSE) || count == 0) {
                return false;
            }
            done += count;
        }
        return true;
    }

    UniqueHandle pipe_;
    UniqueHandle event_;
    ULONGLONG deadline_;
    bool is_too_late_ = false;
};

} // namespace ice::platform
