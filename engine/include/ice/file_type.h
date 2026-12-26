// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace ice {

// What a file is, judged by its first bytes. Its name says nothing about that, because
// everybody can call a program "photo.jpg".
enum class FileType : std::uint8_t {
    unknown,
    windows_program,
    linux_program,
    shortcut,
    pdf,
    old_office,
    rich_text,
    zip,
    rar,
    seven_zip,
    gzip,
    cabinet,
    tar,
    iso,
    jpeg,
    png,
    gif,
    webp,
    mp3,
    mp4,
    matroska,
    wave,
    sqlite,
    virtualbox_disk,
    virtualbox_state,
    vmware_disk,
    qemu_disk,
    hyper_v_disk,
};
inline constexpr FileType last_file_type = FileType::hyper_v_disk; // always the last one above

// type_of() needs this much from the start of a file. If the file is shorter, all of it.
inline constexpr std::size_t start_for_type = 64 * 1024;

[[nodiscard]] FileType type_of(std::span<const std::uint8_t> start) noexcept;

// In plain words, such as "Windows program".
[[nodiscard]] std::string_view to_string(FileType type) noexcept;

// Whether a file is the disk of a virtual machine, or a saved state of one. Whatever is on it
// can only run inside the machine.
//
// Both the type and the name have to fit. A web server also runs PHP code from a file that
// starts like a virtual disk, but only if its name ends in ".php". Disks that Windows opens
// by itself after a double-click don't count, such as ".vhdx".
[[nodiscard]] bool is_virtual_disk(FileType type, std::string_view extension) noexcept;

} // namespace ice
