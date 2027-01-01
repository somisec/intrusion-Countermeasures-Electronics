// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <windows.h>
// These only work after windows.h.
#include <objbase.h>
#include <oleauto.h>

#include <string>

namespace ice::platform {

// Some parts of Windows, such as the scheduled tasks, can only be asked through COM. These classes
// clean up after that.

// As long as this exists, its thread can use COM.
class ComSession {
public:
    ComSession() noexcept : is_ready_(SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) {}
    ~ComSession()
    {
        if (is_ready_) {
            CoUninitialize();
        }
    }

    ComSession(const ComSession&) = delete;
    ComSession& operator=(const ComSession&) = delete;

private:
    bool is_ready_;
};

// A text that belongs to COM.
class ComText {
public:
    ComText() = default;
    explicit ComText(const wchar_t* text) : text_(SysAllocString(text)) {}
    ~ComText() { SysFreeString(text_); }

    ComText(const ComText&) = delete;
    ComText& operator=(const ComText&) = delete;

    [[nodiscard]] BSTR get() const noexcept { return text_; }

    // For a function that puts a text in here.
    [[nodiscard]] BSTR* put() noexcept
    {
        SysFreeString(text_);
        text_ = nullptr;
        return &text_;
    }

    [[nodiscard]] std::wstring text() const
    {
        return text_ != nullptr ? std::wstring(text_, SysStringLen(text_)) : std::wstring();
    }

private:
    BSTR text_ = nullptr;
};

} // namespace ice::platform
