// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/file_type.h"

#include <algorithm>
#include <array>

namespace ice {
namespace {

using namespace std::string_view_literals;

struct Format {
    FileType type;
    std::string_view name;
    std::string_view mark; // ? stands for any byte
    std::size_t place = 0;
};

constexpr std::array formats{
    Format{FileType::linux_program, "Linux program",
           "\x7F"
           "ELF"sv},
    Format{FileType::shortcut, "Windows shortcut", "L\0\0\0\x01\x14\x02\0"sv},
    Format{FileType::pdf, "PDF document", "%PDF-"sv},
    Format{FileType::old_office, "old Office document or installer",
           "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"sv},
    Format{FileType::rich_text, "RTF document", "{\\rtf"sv},
    Format{FileType::zip, "ZIP archive or new Office document", "PK\x03\x04"sv},
    Format{FileType::rar, "RAR archive", "Rar!\x1A\x07"sv},
    Format{FileType::seven_zip, "7-Zip archive", "7z\xBC\xAF\x27\x1C"sv},
    Format{FileType::gzip, "GZIP archive", "\x1F\x8B\x08"sv},
    Format{FileType::cabinet, "cabinet archive", "MSCF\0\0\0\0"sv},
    Format{FileType::tar, "TAR archive", "ustar"sv, 257},
    Format{FileType::iso, "disc image (ISO)", "CD001"sv, 32769},
    Format{FileType::jpeg, "JPEG picture", "\xFF\xD8\xFF"sv},
    Format{FileType::png, "PNG picture", "\x89PNG\r\n\x1A\n"sv},
    Format{FileType::gif, "GIF picture", "GIF8?a"sv},
    Format{FileType::webp, "WebP picture", "RIFF????WEBP"sv},
    Format{FileType::mp3, "MP3 music", "ID3"sv},
    Format{FileType::mp4, "MP4 video", "????ftyp"sv},
    Format{FileType::matroska, "Matroska or WebM video", "\x1A\x45\xDF\xA3"sv},
    Format{FileType::wave, "WAV sound", "RIFF????WAVE"sv},
    Format{FileType::sqlite, "SQLite database", "SQLite format 3\0"sv},
    // This one starts with a text that anybody can change. VirtualBox looks at the number
    // behind it.
    Format{FileType::virtualbox_disk, "disk of VirtualBox", "\x7F\x10\xDA\xBE"sv, 64},
    Format{FileType::virtualbox_state, "saved state of VirtualBox",
           "\x7FVirtualBox SavedState V"sv},
    Format{FileType::vmware_disk, "disk of VMware", "KDMV"sv},
    Format{FileType::qemu_disk, "disk of QEMU", "QFI\xFB"sv},
    Format{FileType::hyper_v_disk, "disk of Hyper-V", "vhdxfile"sv},
};

bool fits(std::span<const std::uint8_t> start, const Format& format) noexcept
{
    return start.size() >= format.place + format.mark.size() &&
           std::ranges::equal(start.subspan(format.place, format.mark.size()), format.mark,
                              [](std::uint8_t byte, char mark) {
                                  return mark == '?' || byte == static_cast<std::uint8_t>(mark);
                              });
}

// A Windows program starts with a tiny one for DOS, and that says where the real one starts.
bool is_windows_program(std::span<const std::uint8_t> start) noexcept
{
    constexpr std::size_t place_of_address = 0x3C;
    if (start.size() < place_of_address + 4 || start[0] != 'M' || start[1] != 'Z') {
        return false;
    }
    std::uint32_t address = 0;
    for (std::size_t i = 4; i > 0; --i) {
        address = address << 8 | start[place_of_address + i - 1];
    }
    if (address <= start.size() - 4) {
        constexpr std::array<std::uint8_t, 4> mark{'P', 'E', 0, 0};
        return std::ranges::equal(start.subspan(address, 4), mark);
    }
    // Somebody can move it far away, where nobody looks. Windows only gives up at 256 MB. In a
    // text that happens to start with MZ, this number is much larger.
    return start.size() >= start_for_type && address < 256 * 1024 * 1024;
}

// The names that go with a type. Everything else has to be checked by the rules.
struct DiskName {
    FileType type;
    std::string_view extension;
};
constexpr std::array disk_names{
    DiskName{FileType::virtualbox_disk, ".vdi"},
    DiskName{FileType::virtualbox_state, ".sav"},
    DiskName{FileType::vmware_disk, ".vmdk"},
    DiskName{FileType::qemu_disk, ".qcow2"},
};

char to_lower(char c) noexcept
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}

} // namespace

FileType type_of(std::span<const std::uint8_t> start) noexcept
{
    if (is_windows_program(start)) {
        return FileType::windows_program;
    }
    const auto format =
        std::ranges::find_if(formats, [start](const Format& one) { return fits(start, one); });
    return format != formats.end() ? format->type : FileType::unknown;
}

std::string_view to_string(FileType type) noexcept
{
    if (type == FileType::windows_program) {
        return "Windows program";
    }
    const auto format = std::ranges::find(formats, type, &Format::type);
    return format != formats.end() ? format->name : "unknown";
}

bool is_virtual_disk(FileType type, std::string_view extension) noexcept
{
    return std::ranges::any_of(disk_names, [&](const DiskName& disk) {
        return disk.type == type && std::ranges::equal(extension, disk.extension, {}, to_lower);
    });
}

} // namespace ice
