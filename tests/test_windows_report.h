// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/byte_io.h"

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

// Reports about programs, in the way that the core of Windows writes them.

inline void write_zero_ended(ice::ByteWriter& writer, std::u16string_view text)
{
    for (const char16_t letter : text) {
        writer.number16(static_cast<std::uint16_t>(letter));
    }
    writer.number16(0);
}

// The user is S-1-5-21-1-2-3-<number>, or nobody without a number.
inline std::vector<std::uint8_t> process_report(std::uint32_t process, std::uint32_t parent,
                                                std::uint32_t user, std::string_view name,
                                                std::u16string_view command)
{
    ice::ByteWriter writer;
    writer.number64(0xFFFFB701E0349080); // an address
    writer.number32(process);
    writer.number32(parent);
    writer.number32(2);     // the session
    writer.number32(0x103); // there is no exit code yet
    writer.number64(0x38DF97000);
    writer.number32(0); // no flags
    if (user == 0) {
        writer.number32(0);
    } else {
        writer.number64(0xFFFFA3064E881B60); // another address, and some room
        writer.number64(0);
        writer.bytes(std::vector<std::uint8_t>{1, 5, 0, 0, 0, 0, 0, 5});
        for (const std::uint32_t part : {21U, 1U, 2U, 3U, user}) {
            writer.number32(part);
        }
    }
    writer.bytes({reinterpret_cast<const std::uint8_t*>(name.data()), name.size()});
    writer.bytes(std::vector<std::uint8_t>{0});
    write_zero_ended(writer, command);
    write_zero_ended(writer, u""); // the name of its package
    write_zero_ended(writer, u""); // and of the app in it
    return writer.result();
}

inline std::vector<std::uint8_t> load_report(std::uint32_t process, std::u16string_view file)
{
    ice::ByteWriter writer;
    writer.number64(0x7FF907620000);
    writer.number64(0x1B000);
    writer.number32(process);
    writer.number32(0x2C6B1); // its checksum and its time
    writer.number32(0x4A088EAA);
    writer.number32(0);
    writer.number64(0x7FF907620000);
    writer.number64(0);
    writer.number64(0);
    write_zero_ended(writer, file);
    return writer.result();
}
