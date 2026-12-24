// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/virtual_disk.h"

#include <algorithm>

namespace ice {
namespace {

struct Format {
    std::string_view extension;
    std::size_t place; // where the mark is
    std::string_view mark;
};

constexpr Format formats[] = {
    {".vdi", 64, "\x7F\x10\xDA\xBE"},           // VirtualBox
    {".sav", 0, "\x7FVirtualBox SavedState V"}, // the memory of a paused machine
    {".vmdk", 0, "KDMV"},                       // VMware
    {".qcow2", 0, "QFI\xFB"},                   // QEMU
};

// Only for the letters from A to Z, because the extensions have no others.
constexpr char to_lower(char c) noexcept
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

bool has_name(std::string_view extension, const Format& format) noexcept
{
    return std::ranges::equal(extension, format.extension, {}, to_lower);
}

bool has_mark(std::span<const std::uint8_t> start, const Format& format) noexcept
{
    return start.size() >= format.place + format.mark.size() &&
           std::ranges::equal(start.subspan(format.place, format.mark.size()), format.mark, {}, {},
                              [](char c) { return static_cast<std::uint8_t>(c); });
}

} // namespace

bool is_virtual_disk(std::string_view extension, std::span<const std::uint8_t> start) noexcept
{
    return std::ranges::any_of(formats, [&](const Format& format) {
        return has_name(extension, format) && has_mark(start, format);
    });
}

bool has_name_of_virtual_disk(std::string_view extension) noexcept
{
    return std::ranges::any_of(formats,
                               [&](const Format& format) { return has_name(extension, format); });
}

} // namespace ice
