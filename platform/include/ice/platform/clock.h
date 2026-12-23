// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace ice::platform {

// The time in the unit that Windows uses for files: steps of 100 nanoseconds since the
// year 1601.
[[nodiscard]] std::uint64_t windows_time();

} // namespace ice::platform
