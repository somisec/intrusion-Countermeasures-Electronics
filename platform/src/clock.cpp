// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/clock.h"

#include <windows.h>

namespace ice::platform {

std::uint64_t windows_time()
{
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return (static_cast<std::uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
}

} // namespace ice::platform
