// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/file_type.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace std::string_literals;
using ice::FileType;

FileType type_of(const std::string& start)
{
    return ice::type_of({reinterpret_cast<const std::uint8_t*>(start.data()), start.size()});
}

// The parts of a Windows program that Windows looks at first. `address` says where the real
// start is, and `mark` is what stands there.
std::string program(std::uint32_t address, const std::string& mark = "PE\0\0"s,
                    std::size_t size = 4096)
{
    std::string start(size, '\0');
    start.replace(0, 2, "MZ");
    for (std::size_t i = 0; i < 4; ++i) {
        start[0x3C + i] = static_cast<char>(address >> (8 * i) & 0xFF);
    }
    if (address < size) {
        start.replace(address, mark.size(), mark);
        start.resize(size);
    }
    return start;
}

TEST(FileType, KnowsWindowsPrograms)
{
    EXPECT_EQ(type_of(program(0x80)), FileType::windows_program);
    EXPECT_EQ(type_of(program(0x40)), FileType::windows_program);
    EXPECT_EQ(type_of(program(4092)), FileType::windows_program); // the last four bytes
}

TEST(FileType, IsNotFooledByTheFirstTwoLetters)
{
    EXPECT_EQ(type_of("MZ"), FileType::unknown);
    EXPECT_EQ(type_of("MZ is short for Mark Zbikowski, who invented this format at Microsoft. "
                      "It is still the start of every program."),
              FileType::unknown);
    EXPECT_EQ(type_of(program(0x80, "NE\0\0"s)), FileType::unknown); // from the days of Windows 3
    EXPECT_EQ(type_of(program(4093)), FileType::unknown);
    EXPECT_EQ(type_of(program(5000)), FileType::unknown); // after the end of the file
    EXPECT_EQ(type_of(program(0xFFFFFFFF)), FileType::unknown);
    EXPECT_EQ(type_of(program(0xFFFFFFFC)), FileType::unknown);
}

// Windows starts a program even if its real start is far away from the first bytes.
TEST(FileType, FindsAProgramWithItsRealStartFarAway)
{
    constexpr std::uint32_t megabyte = 1024 * 1024;
    const auto type = [](std::uint32_t address) {
        return type_of(program(address, "PE\0\0"s, ice::start_for_type));
    };
    EXPECT_EQ(type(100 * megabyte), FileType::windows_program);
    EXPECT_EQ(type(256 * megabyte - 1), FileType::windows_program);
    EXPECT_EQ(type(256 * megabyte), FileType::unknown);
}

std::string at(std::size_t place, std::string_view mark)
{
    return std::string(place, '\0') + std::string(mark);
}

TEST(FileType, KnowsManyOthers)
{
    const std::pair<std::string, FileType> examples[] = {
        {"\x7F"
         "ELF\x02\x01\x01"s,
         FileType::linux_program},
        {"L\0\0\0\x01\x14\x02\0\0\0\0\0"s, FileType::shortcut},
        {"%PDF-1.7\n", FileType::pdf},
        {"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", FileType::old_office},
        {"{\\rtf1\\ansi", FileType::rich_text},
        {"PK\x03\x04\x14", FileType::zip},
        {"Rar!\x1A\x07\x01\0"s, FileType::rar},
        {"7z\xBC\xAF\x27\x1C\0\x04"s, FileType::seven_zip},
        {"\x1F\x8B\x08\0"s, FileType::gzip},
        {"MSCF\0\0\0\0"s, FileType::cabinet},
        {at(257, "ustar"), FileType::tar},
        {at(32769, "CD001"), FileType::iso},
        {"\xFF\xD8\xFF\xE0", FileType::jpeg},
        {"\x89PNG\r\n\x1A\n", FileType::png},
        {"GIF87a", FileType::gif},
        {"GIF89a", FileType::gif},
        {"RIFF\x24\x01\0\0WEBPVP8 "s, FileType::webp},
        {"RIFF\x24\x01\0\0WAVEfmt "s, FileType::wave},
        {"ID3\x04", FileType::mp3},
        {"\0\0\0\x20"
         "ftypisom"s,
         FileType::mp4},
        {"\x1A\x45\xDF\xA3", FileType::matroska},
        {"SQLite format 3\0"s, FileType::sqlite},
        {at(64, "\x7F\x10\xDA\xBE"), FileType::virtualbox_disk},
        {"\x7FVirtualBox SavedState V2.0\n", FileType::virtualbox_state},
        {"KDMV\x01", FileType::vmware_disk},
        {"QFI\xFB", FileType::qemu_disk},
        {"vhdxfile", FileType::hyper_v_disk},
    };
    for (const auto& [start, type] : examples) {
        EXPECT_EQ(type_of(start), type) << ice::to_string(type);
        EXPECT_EQ(type_of(start + std::string(ice::start_for_type, '.')), type)
            << ice::to_string(type);
        EXPECT_NE(ice::to_string(type), "unknown");
    }
    EXPECT_EQ(ice::to_string(FileType::windows_program), "Windows program");
    EXPECT_EQ(type_of(""), FileType::unknown);
    EXPECT_EQ(type_of("just a text"), FileType::unknown);
}

// Every file ends somewhere, and ICE must not read behind that. The Linux build finds it if
// it does.
TEST(FileType, WorksWithEveryShortStart)
{
    for (const std::string& whole :
         {program(0x80, "PE\0\0"s, 200), at(257, "ustar"), at(64, "\x7F\x10\xDA\xBE")}) {
        for (std::size_t size = 0; size < whole.size(); ++size) {
            const std::vector<std::uint8_t> start(
                whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(size));
            const FileType type = ice::type_of(start);
            EXPECT_TRUE(type == FileType::unknown || (whole[0] == 'M' && size >= 0x84)) << size;
        }
    }
}

// Whatever is on such a disk can only run inside the virtual machine. But the name has to fit
// as well. PHP, for example, runs its code even if something else comes first.
TEST(FileType, OnlyCallsAFileAVirtualDiskIfTheNameFits)
{
    using ice::is_virtual_disk;
    EXPECT_TRUE(is_virtual_disk(FileType::virtualbox_disk, ".vdi"));
    EXPECT_TRUE(is_virtual_disk(FileType::virtualbox_disk, ".VDI"));
    EXPECT_TRUE(is_virtual_disk(FileType::virtualbox_state, ".sav"));
    EXPECT_TRUE(is_virtual_disk(FileType::vmware_disk, ".vmdk"));
    EXPECT_TRUE(is_virtual_disk(FileType::qemu_disk, ".qcow2"));

    for (const char* const name : {".php", ".exe", ".vdix", ".vd", ".vmdk", ""}) {
        EXPECT_FALSE(is_virtual_disk(FileType::virtualbox_disk, name)) << name;
    }
    EXPECT_FALSE(is_virtual_disk(FileType::unknown, ".vdi"));
    EXPECT_FALSE(is_virtual_disk(FileType::windows_program, ".vdi"));

    // Windows can open these two on its own, so they can bring malware to the PC.
    EXPECT_FALSE(is_virtual_disk(FileType::hyper_v_disk, ".vhdx"));
    EXPECT_FALSE(is_virtual_disk(FileType::iso, ".iso"));
}

} // namespace
