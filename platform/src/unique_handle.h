// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <windows.h>

namespace ice::platform {

// Owns a Windows handle and closes it at the end of the scope,
// also when an exception is thrown halfway.
class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle) noexcept : handle_(handle) {}

    ~UniqueHandle()
    {
        if (valid()) {
            CloseHandle(handle_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    // Windows marks a failed handle in two ways, depending on the function.
    [[nodiscard]] bool valid() const noexcept
    {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

private:
    HANDLE handle_;
};

} // namespace ice::platform
