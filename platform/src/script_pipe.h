// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "unique_handle.h"

#include <windows.h>
// These only work after windows.h.
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace ice::platform {

// How ice-amsi.dll asks ICE in the background about a script. Both of them use this file. The DLL
// runs inside of other programs, so it has nothing else from ICE in it, and every wait has an end.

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

// Every account has a number, such as S-1-5-21-...-1001. Empty if Windows doesn't say who the user
// of this program is.
[[nodiscard]] inline std::wstring id_of_user_as_text()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return {};
    }
    const UniqueHandle owner(token);
    alignas(TOKEN_USER) std::byte buffer[256];
    DWORD size = 0;
    LPWSTR text = nullptr;
    if (!GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &size) ||
        !ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(buffer)->User.Sid, &text)) {
        return {};
    }
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> memory(text, LocalFree);
    return text;
}

// Every user has an ICE of their own, and it runs with the rights of this user.
[[nodiscard]] inline std::wstring script_pipe_of(const std::wstring& user)
{
    return L"\\\\.\\pipe\\ICE scripts " + user;
}

// Any program can make a pipe with this name, also one that belongs to somebody else, or one that
// has fewer rights than others. It would get to read all scripts, and could stop them.
[[nodiscard]] inline bool belongs_to(const std::wstring& user, HANDLE pipe)
{
    PSID owner = nullptr;
    PACL label = nullptr;
    PSECURITY_DESCRIPTOR security = nullptr;
    if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT,
                        OWNER_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, &owner, nullptr,
                        nullptr, &label, &security) != ERROR_SUCCESS) {
        return false;
    }
    const std::unique_ptr<void, decltype(&LocalFree)> memory(security, LocalFree);
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(owner, &text)) {
        return false;
    }
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> memory_of_text(text, LocalFree);
    if (user != text) {
        return false;
    }
    // Windows marks everything that a program with fewer rights makes, such as a browser. Without
    // a mark, it's from a normal one.
    for (DWORD i = 0; label != nullptr && i < label->AceCount; ++i) {
        void* entry = nullptr;
        if (GetAce(label, i, &entry) &&
            static_cast<const ACE_HEADER*>(entry)->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE) {
            auto* const level =
                reinterpret_cast<PSID>(&static_cast<SYSTEM_MANDATORY_LABEL_ACE*>(entry)->SidStart);
            if (*GetSidSubAuthority(level, 0) < SECURITY_MANDATORY_MEDIUM_RID) {
                return false;
            }
        }
    }
    return true;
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
