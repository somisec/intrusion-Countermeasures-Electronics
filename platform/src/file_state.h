// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/checked_files.h"
#include "open_file.h"

#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <optional>

namespace ice::platform {

// Gives a file its mark: a short number that is different as soon as somebody has changed
// the file.
//
// Its size and its times aren't enough for that. A program can replace a part of a file
// and then put all of its times back. But Windows also counts every change on a drive, in
// the "USN journal", and keeps the number of the last one with each file. Only an
// administrator could fake that.
//
// Gives nothing if the drive has no such journal. Then nobody can tell whether a file has
// changed.
[[nodiscard]] std::optional<FileMark> mark_of(const OpenFile& file);

// The same for a file that isn't open. This doesn't read the file, so another antivirus has
// no reason to check it.
[[nodiscard]] std::optional<FileMark> mark_of(const std::filesystem::path& path);

// Whether some program has the file open and can write to it, also through a memory mapping.
// Such a program can change the file several times, and it still keeps the same mark.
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
