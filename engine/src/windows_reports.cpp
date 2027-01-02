// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/windows_reports.h"

#include "ice/byte_io.h"

#include <algorithm>
#include <format>

namespace ice {
namespace {

// Texts end with a zero.
std::string read_short_letters(ByteReader& reader)
{
    std::string text;
    while (const std::uint8_t letter = reader.bytes(1)[0]) {
        text += static_cast<char>(letter);
    }
    return text;
}

std::u16string read_letters(ByteReader& reader)
{
    std::u16string text;
    while (const std::uint16_t letter = reader.number16()) {
        text += static_cast<char16_t>(letter);
    }
    return text;
}

// Every account has a number, such as S-1-5-21-...-1001. Its first part, which is 5 here, has the
// highest byte first. All others have it last.
std::string read_user(ByteReader& reader)
{
    constexpr std::size_t rest_of_address = 12;
    constexpr int most_parts = 15;
    if (reader.number32() == 0) {
        return {}; // this one belongs to nobody
    }
    reader.skip(rest_of_address);
    const int version = reader.bytes(1)[0];
    const int parts = reader.bytes(1)[0];
    if (version != 1 || parts > most_parts) {
        throw DamagedData("there is no such user");
    }
    std::uint64_t first = 0;
    for (const std::uint8_t byte : reader.bytes(6)) {
        first = first << 8 | byte;
    }
    std::string user = std::format("S-1-{}", first);
    for (int i = 0; i < parts; ++i) {
        user += std::format("-{}", reader.number32());
    }
    return user;
}

char16_t in_small_letter(char16_t letter)
{
    return letter >= u'A' && letter <= u'Z' ? static_cast<char16_t>(letter - u'A' + u'a') : letter;
}

} // namespace

ProcessReport read_process_report(std::span<const std::uint8_t> report)
{
    ByteReader reader(report);
    ProcessReport result;
    // ICE leaves out the addresses in the core of Windows. They would only help an attacker.
    reader.skip(8);
    result.process = reader.number32();
    result.parent = reader.number32();
    reader.skip(4 + 4 + 8 + 4); // the session, the exit code, another address and some flags
    result.user = read_user(reader);
    result.name = read_short_letters(reader);
    result.command = read_letters(reader);
    return result;
}

LoadReport read_load_report(std::span<const std::uint8_t> report)
{
    ByteReader reader(report);
    LoadReport result;
    reader.skip(8 + 8); // its address and its size in the memory of the program
    result.process = reader.number32();
    reader.skip(4 + 4 + 4 + 8 + 16); // a few numbers from the file, and room for later
    result.file = read_letters(reader);
    return result;
}

bool is_called(const std::u16string& file, const std::string& name)
{
    const std::size_t folder = file.rfind(u'\\');
    const std::u16string_view file_name =
        std::u16string_view(file).substr(folder == std::u16string::npos ? 0 : folder + 1);
    return std::ranges::equal(
        file_name, name, {},
        [](char16_t letter) { return in_small_letter(static_cast<char16_t>(letter & 0xFF)); },
        [](char letter) { return in_small_letter(static_cast<unsigned char>(letter)); });
}

} // namespace ice
