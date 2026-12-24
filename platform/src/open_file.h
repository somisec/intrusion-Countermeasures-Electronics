// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "unique_handle.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>

namespace ice::platform {

// An open file. It remembers its path for the error messages: everything here
// throws WindowsError when Windows says no.
class OpenFile {
public:
    // `access`, `sharing` and `how` are the values that CreateFileW takes.
    OpenFile(const std::filesystem::path& path, DWORD access, DWORD sharing, DWORD how);

    // Fills the buffer as far as possible. Gives 0 at the end of the file.
    [[nodiscard]] std::size_t read(std::span<std::uint8_t> buffer);
    void write(std::span<const std::uint8_t> data);
    void go_to_start() { go_to(0); }
    void go_to(std::uint64_t offset);

    // Waits until everything is really on the disk.
    void flush();

    [[nodiscard]] std::uint64_t size() const;
    [[nodiscard]] FILE_BASIC_INFO times_and_attributes() const;
    void set_times_and_attributes(FILE_BASIC_INFO info);

    // Where the file really is, after following every link.
    [[nodiscard]] std::wstring final_path() const;

    // Deletes exactly this file, even if its name now belongs to another one.
    // It disappears when this object is gone.
    void remove();

    // The same for cleaning up after an error: it gives false instead of throwing.
    bool try_remove() noexcept;

    // For Windows functions that want to read an open file themselves.
    [[nodiscard]] HANDLE handle() const noexcept { return handle_.get(); }

private:
    [[noreturn]] void fail(std::string_view action) const;

    std::filesystem::path path_;
    UniqueHandle handle_;
};

// Opens a file to read it. Other programs can still read, write, rename and delete it.
// Only one thing has to wait until ICE closes it: putting another file in its place.
[[nodiscard]] OpenFile open_for_reading(const std::filesystem::path& path);

// Files are read in blocks of this size, so a huge file doesn't fill the memory.
inline constexpr std::size_t size_of_block = 1024 * 1024;

} // namespace ice::platform
