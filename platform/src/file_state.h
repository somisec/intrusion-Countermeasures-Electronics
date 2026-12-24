// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "open_file.h"

#include <cstdint>

namespace ice::platform {

// Whether some program has the file open and can write to it, also through a memory mapping.
//
// Windows only answers this by locking the file for a very short moment. If another program
// wants to open it for writing right then, it can't.
[[nodiscard]] bool can_somebody_write(const OpenFile& file);

// The number of a file on its drive. It stays the same if somebody renames or changes the
// file, but another file with the same name has another number.
struct FileNumber {
    std::uint64_t drive = 0;
    std::uint64_t file = 0;

    bool operator==(const FileNumber&) const = default;
};
[[nodiscard]] FileNumber number_of(const OpenFile& file);

} // namespace ice::platform
