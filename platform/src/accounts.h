// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "unique_handle.h"

#include <windows.h>
// These only work after windows.h.
#include <aclapi.h>
#include <sddl.h>

#include <cstddef>
#include <memory>
#include <string>

namespace ice::platform {

// Every account has a number, such as S-1-5-21-...-1001. Empty if Windows can't read it.
[[nodiscard]] inline std::wstring text_of(PSID account)
{
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(account, &text)) {
        return {};
    }
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> memory(text, LocalFree);
    return text;
}

// The account that this program runs with. Empty if Windows doesn't say.
[[nodiscard]] inline std::wstring id_of_this_user()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return {};
    }
    const UniqueHandle owner(token);
    alignas(TOKEN_USER) std::byte buffer[256];
    DWORD size = 0;
    if (!GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &size)) {
        return {};
    }
    return text_of(reinterpret_cast<const TOKEN_USER*>(buffer)->User.Sid);
}

// Any program can make a pipe with any name, also one that belongs to somebody else, or one that
// has fewer rights than others. So whoever opens a pipe has to ask who has made it.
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
    if (user.empty() || user != text_of(owner)) {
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

} // namespace ice::platform
