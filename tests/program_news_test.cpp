// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/program_news.h"

#include "ice/byte_io.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace {

using ice::CodeLoaded;
using ice::DamagedData;
using ice::NewsLost;
using ice::ProgramNews;
using ice::ProgramStarted;
using ice::read_program_news;

ProgramStarted example()
{
    return {.process = 1234,
            .time = 0x01DC000000000000,
            .file = u"\\Device\\HarddiskVolume3\\a\\\u65E5\u672C.exe",
            .command = std::u16string(u"a.exe \xD800 b"), // half of a letter, which Windows allows
            .is_cut = true,
            .parent = 5678,
            .parent_file = u"\\Device\\HarddiskVolume3\\Windows\\explorer.exe",
            .real_parent_file = u"\\Device\\HarddiskVolume3\\b.exe"};
}

TEST(ProgramNews, SurviveTheTrip)
{
    for (const ProgramNews& news :
         {ProgramNews(example()), ProgramNews(ProgramStarted{}),
          ProgramNews(CodeLoaded{99, u"\\Device\\CdRom0\\a.dll"}), ProgramNews(NewsLost{})}) {
        EXPECT_EQ(read_program_news(to_bytes(news)), news);
    }
}

TEST(ProgramNews, HaveToBeComplete)
{
    for (const ProgramNews& news :
         {ProgramNews(example()), ProgramNews(CodeLoaded{99, u"a.dll"}), ProgramNews(NewsLost{})}) {
        std::vector<std::uint8_t> bytes = to_bytes(news);
        for (std::size_t size = 0; size < bytes.size(); ++size) {
            EXPECT_THROW(static_cast<void>(read_program_news(std::span(bytes).first(size))),
                         DamagedData)
                << size;
        }
        bytes.push_back(0);
        EXPECT_THROW(static_cast<void>(read_program_news(bytes)), DamagedData);
    }
}

TEST(ProgramNews, RefuseWhatMakesNoSense)
{
    const std::vector<std::uint8_t> unknown_kind{3, 0};
    EXPECT_THROW(static_cast<void>(read_program_news(unknown_kind)), DamagedData);

    // A text that says it has far more letters than there are.
    std::vector<std::uint8_t> bytes = to_bytes(CodeLoaded{1, u"a"});
    bytes[6 + 7] = 0xFF;
    EXPECT_THROW(static_cast<void>(read_program_news(bytes)), DamagedData);
}

} // namespace
