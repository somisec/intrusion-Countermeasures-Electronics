// SPDX-License-Identifier: GPL-3.0-or-later
#include "file_contents.h"

#include "ice/platform/windows_error.h"

#include <algorithm>

namespace ice::platform {

std::size_t FileContents::read(std::uint64_t place, std::span<std::uint8_t> into)
{
    // Windows can't even ask for a place that is too large, and a file can make one up.
    if (place >= size_) {
        return 0;
    }
    constexpr std::size_t most_at_once = 1024 * 1024;
    std::size_t done = 0;
    while (done < into.size()) {
        const std::uint64_t next = place + done;
        OVERLAPPED where{};
        where.Offset = static_cast<DWORD>(next & 0xFFFF'FFFF);
        where.OffsetHigh = static_cast<DWORD>(next >> 32);
        const auto size = static_cast<DWORD>(std::min(into.size() - done, most_at_once));
        DWORD count = 0;
        if (!ReadFile(file_, into.data() + done, size, &count, &where) &&
            GetLastError() != ERROR_HANDLE_EOF) {
            throw WindowsError("can't read the file", GetLastError());
        }
        if (count == 0) {
            break; // the end of the file
        }
        done += count;
    }
    return done;
}

} // namespace ice::platform
