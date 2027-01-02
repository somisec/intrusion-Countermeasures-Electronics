// SPDX-License-Identifier: GPL-3.0-or-later
#include "program_pipe.h"

#include "accounts.h"

#include <windows.h>

#include <array>

namespace ice::platform {

std::wstring id_of_account(const wchar_t* name)
{
    std::array<BYTE, SECURITY_MAX_SID_SIZE> id{};
    std::array<wchar_t, 256> domain{};
    auto size_of_id = static_cast<DWORD>(id.size());
    auto size_of_domain = static_cast<DWORD>(domain.size());
    SID_NAME_USE kind = SidTypeUnknown;
    if (!LookupAccountNameW(nullptr, name, id.data(), &size_of_id, domain.data(), &size_of_domain,
                            &kind)) {
        return {};
    }
    return text_of(id.data());
}

} // namespace ice::platform
