// SPDX-License-Identifier: GPL-3.0-or-later
#include "file_state.h"

#include "ice/platform/windows_error.h"
#include "unique_handle.h"

#include <windows.h>

namespace ice::platform {

bool can_somebody_write(const OpenFile& file)
{
    // Windows only opens a file without FILE_SHARE_WRITE if nobody can write to it.
    const UniqueHandle alone(
        ReOpenFile(file.handle(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0));
    return !alone.valid();
}

FileNumber number_of(const OpenFile& file)
{
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file.handle(), &info)) {
        const DWORD code = GetLastError();
        throw WindowsError("can't find out which file this is", code);
    }
    return {info.dwVolumeSerialNumber,
            static_cast<std::uint64_t>(info.nFileIndexHigh) << 32 | info.nFileIndexLow};
}

} // namespace ice::platform
