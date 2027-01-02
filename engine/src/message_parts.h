// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/byte_io.h"
#include "ice/program_info.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace ice {

// What the messages between the programs of ICE are made of. Every read function throws
// DamagedData if the bytes make no sense.

inline void write_text(ByteWriter& writer, std::string_view text)
{
    writer.number64(text.size());
    writer.bytes({reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

inline std::string read_text(ByteReader& reader)
{
    const std::uint64_t size = reader.number64();
    if (size > reader.bytes_left()) {
        throw DamagedData("a text in a message is too long");
    }
    const std::span<const std::uint8_t> bytes = reader.bytes(static_cast<std::size_t>(size));
    return {bytes.begin(), bytes.end()};
}

// The same for a text that has to stay exactly as Windows has it, such as the name of a file.
inline void write_letters(ByteWriter& writer, std::u16string_view text)
{
    writer.number64(text.size());
    for (const char16_t letter : text) {
        writer.number16(static_cast<std::uint16_t>(letter));
    }
}

inline std::u16string read_letters(ByteReader& reader)
{
    const std::uint64_t count = reader.number64();
    if (count > reader.bytes_left() / 2) {
        throw DamagedData("a text in a message is too long");
    }
    std::u16string text(static_cast<std::size_t>(count), u'\0');
    for (char16_t& letter : text) {
        letter = static_cast<char16_t>(reader.number16());
    }
    return text;
}

enum class Lines { one, many };

// The user gets to see these texts. With control characters, a text could move the cursor,
// hide lines or change colours in a terminal, so they become blanks. What a file has a say in
// may only have one line: with a second one, it could look like a message from ICE itself.
inline std::string read_text_for_user(ByteReader& reader, Lines lines)
{
    std::string text = read_text(reader);
    const auto code_at = [&text](std::size_t i) {
        return i < text.size() ? static_cast<unsigned char>(text[i]) : 0;
    };
    for (std::size_t i = 0; i < text.size(); ++i) {
        const bool new_line = text[i] == '\n' && lines == Lines::many;
        if ((code_at(i) < 0x20 && !new_line) || code_at(i) == 0x7F) {
            text[i] = ' ';
        }
        // In UTF-8, there are more of them from C2 80 to C2 9F.
        if (code_at(i) == 0xC2 && code_at(i + 1) >= 0x80 && code_at(i + 1) < 0xA0) {
            text[i] = ' ';
            text[i + 1] = ' ';
        }
    }
    return text;
}

inline bool read_bool(ByteReader& reader)
{
    const std::uint16_t value = reader.number16();
    if (value > 1) {
        throw DamagedData("a message has a wrong value for yes or no");
    }
    return value == 1;
}

// Gives a value of the type, up to the last one that exists.
template <typename Enum> Enum read_enum(ByteReader& reader, Enum last)
{
    const std::uint16_t value = reader.number16();
    if (value > static_cast<std::uint16_t>(last)) {
        throw DamagedData("a message has a value that doesn't exist");
    }
    return static_cast<Enum>(value);
}

template <typename Enum> void write_enum(ByteWriter& writer, Enum value)
{
    writer.number16(static_cast<std::uint16_t>(value));
}

inline void check_end(const ByteReader& reader)
{
    if (reader.bytes_left() != 0) {
        throw DamagedData("there is more in a message than there should be");
    }
}

void write_program(ByteWriter& writer, const ProgramInfo& program);
[[nodiscard]] ProgramInfo read_program_info(ByteReader& reader);

} // namespace ice
