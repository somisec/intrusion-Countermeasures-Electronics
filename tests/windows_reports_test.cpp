// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/windows_reports.h"

#include "ice/byte_io.h"
#include "test_windows_report.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ice::DamagedData;
using ice::read_load_report;
using ice::read_process_report;

std::vector<std::uint8_t> from_hex(std::string_view text)
{
    std::vector<std::uint8_t> bytes;
    for (std::size_t i = 0; i + 1 < text.size(); i += 2) {
        bytes.push_back(
            static_cast<std::uint8_t>(std::stoi(std::string(text.substr(i, 2)), nullptr, 16)));
    }
    return bytes;
}

TEST(WindowsReports, ReadARealProgram)
{
    // From Windows Server 2025, for: "C:\Windows\System32\whoami.exe"   /user  ä水
    const ice::ProcessReport report = read_process_report(
        from_hex("809034e001b7ffff20050000c00c000002000000030100000070f98d03000000"
                 "00000000601b884e06a3ffff0000000000000000010500000000000515000000"
                 "0100000002000000030000000a04000077686f616d692e65786500220043003a"
                 "005c00570069006e0064006f00770073005c00530079007300740065006d0033"
                 "0032005c00770068006f0061006d0069002e0065007800650022002000200020"
                 "002f00750073006500720020002000e400346c000000000000"));

    EXPECT_EQ(report.process, 1312U);
    EXPECT_EQ(report.parent, 3264U);
    EXPECT_EQ(report.user, "S-1-5-21-1-2-3-1034");
    EXPECT_EQ(report.name, "whoami.exe");
    EXPECT_EQ(report.command, u"\"C:\\Windows\\System32\\whoami.exe\"   /user  \u00E4\u6C34");
}

TEST(WindowsReports, ReadARealLibrary)
{
    const ice::LoadReport report =
        read_load_report(from_hex("00006207f97f000000b0010000000000c00c0000b1c60200aa8e084a00000000"
                                  "00006207f97f0000000000000000000000000000000000005c00440065007600"
                                  "6900630065005c0048006100720064006400690073006b0056006f006c007500"
                                  "6d00650033005c00570069006e0064006f00770073005c005300790073007400"
                                  "65006d00330032005c006b00650072006e0065006c002e006100700070006300"
                                  "6f00720065002e0064006c006c000000"));

    EXPECT_EQ(report.process, 3264U);
    EXPECT_EQ(report.file, u"\\Device\\HarddiskVolume3\\Windows\\System32\\kernel.appcore.dll");
}

TEST(WindowsReports, KnowProgramsThatBelongToNobody)
{
    const ice::ProcessReport report = read_process_report(process_report(4, 0, 0, "System", u""));
    EXPECT_EQ(report.process, 4U);
    EXPECT_EQ(report.user, "");
    EXPECT_EQ(report.name, "System");
    EXPECT_EQ(report.command, u"");
}

TEST(WindowsReports, NeverReadBehindTheirEnd)
{
    const std::vector<std::uint8_t> program = process_report(1, 2, 1001, "a.exe", u"a.exe -b");
    const std::size_t rest = 4; // the two empty texts at the end, which ICE doesn't need
    for (std::size_t size = 0; size + rest < program.size(); ++size) {
        EXPECT_THROW(static_cast<void>(read_process_report(std::span(program).first(size))),
                     DamagedData)
            << size;
    }
    const std::vector<std::uint8_t> library = load_report(1, u"\\Device\\a.dll");
    for (std::size_t size = 0; size < library.size(); ++size) {
        EXPECT_THROW(static_cast<void>(read_load_report(std::span(library).first(size))),
                     DamagedData)
            << size;
    }
}

TEST(WindowsReports, MayHaveSomethingNewAtTheEnd)
{
    std::vector<std::uint8_t> program = process_report(1, 2, 1001, "a.exe", u"a.exe -b");
    program.insert(program.end(), 100, 0xFF);
    EXPECT_EQ(read_process_report(program).command, u"a.exe -b");
}

TEST(WindowsReports, RefuseAUserThatCantExist)
{
    const std::size_t place_of_user = 52;
    std::vector<std::uint8_t> program = process_report(1, 2, 1001, "a.exe", u"a.exe");
    program[place_of_user] = 2; // another version
    EXPECT_THROW(static_cast<void>(read_process_report(program)), DamagedData);
    program[place_of_user] = 1;
    program[place_of_user + 1] = 16; // too many parts
    program.resize(1000, 1);
    EXPECT_THROW(static_cast<void>(read_process_report(program)), DamagedData);
}

// Windows only says one half of every letter in the name, so 日本.exe has the same one as å,.exe.
TEST(WindowsReports, FindTheFileToAName)
{
    EXPECT_TRUE(ice::is_called(u"\\Device\\a\\Setup.exe", "setup.EXE"));
    EXPECT_TRUE(ice::is_called(u"\\Device\\a\\\u65E5\u672C.exe", "\xE5,.exe"));
    EXPECT_TRUE(ice::is_called(u"setup.exe", "setup.exe"));
    EXPECT_FALSE(ice::is_called(u"\\Device\\setup.exe\\b.exe", "setup.exe"));
    EXPECT_FALSE(ice::is_called(u"\\Device\\a\\setup.exe", "up.exe"));
    EXPECT_FALSE(ice::is_called(u"", "setup.exe"));
}

} // namespace
