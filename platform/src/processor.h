// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <windows.h>

namespace ice::platform {

// Windows can run ICE on an ARM processor, by translating its code all the time.
[[nodiscard]] inline bool has_arm_processor()
{
    USHORT of_this_program = 0;
    USHORT of_the_pc = 0;
    return IsWow64Process2(GetCurrentProcess(), &of_this_program, &of_the_pc) &&
           of_the_pc == IMAGE_FILE_MACHINE_ARM64;
}

} // namespace ice::platform
