// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/byte_io.h"
#include "ice/quarantine_record.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <random>
#include <span>
#include <string>
#include <vector>

namespace {

using ice::ByteReader;
using ice::ByteWriter;
using ice::DamagedData;
using ice::QuarantineRecord;
using Bytes = std::vector<std::uint8_t>;

QuarantineRecord example()
{
    QuarantineRecord record;
    record.original_path = u"\\\\?\\C:\\r\u00E4ksm\u00F6rg\u00E5s.exe";
    record.original_path += static_cast<char16_t>(0xD800); // not valid text, but a possible name
    record.sha256.fill(0xAB);
    record.size = 5'000'000'000; // more than fits in 32 bits
    record.reason = "found on the list: my-list.txt";
    record.moved_at = 134'112'345'678'901'234;
    record.created_at = 1;
    record.changed_at = 2;
    record.attributes = 0x22;
    record.download_note = "[ZoneTransfer]\r\nZoneId=3\r\n";
    std::iota(record.key.begin(), record.key.end(), static_cast<std::uint8_t>(0));
    return record;
}

QuarantineRecord read(const Bytes& bytes)
{
    const std::span<const std::uint8_t> all(bytes);
    const std::size_t size = ice::read_record_size(all.first(ice::start_size));
    EXPECT_EQ(ice::start_size + size, bytes.size());
    return ice::read_record(all.subspan(ice::start_size));
}

TEST(ByteReader, ReadsBackWhatByteWriterWrote)
{
    ByteWriter writer;
    writer.number16(0x1234);
    writer.number32(0x89ABCDEF);
    writer.number64(0x0123456789ABCDEF);
    EXPECT_EQ(writer.result().front(), 0x34); // the lowest byte comes first

    ByteReader reader(writer.result());
    EXPECT_EQ(reader.number16(), 0x1234U);
    EXPECT_EQ(reader.number32(), 0x89ABCDEFU);
    EXPECT_EQ(reader.number64(), 0x0123456789ABCDEFU);
    EXPECT_EQ(reader.bytes_left(), 0U);
}

TEST(ByteReader, NeverReadsPastTheEnd)
{
    const Bytes three_bytes{1, 2, 3};
    ByteReader reader(three_bytes);

    EXPECT_THROW(static_cast<void>(reader.number32()), DamagedData);
    EXPECT_THROW(static_cast<void>(reader.bytes(SIZE_MAX)), DamagedData);
    EXPECT_EQ(reader.bytes(3).size(), 3U);
}

TEST(QuarantineRecord, SurvivesWritingAndReading)
{
    const QuarantineRecord before = example();
    const QuarantineRecord after = read(ice::to_bytes(before));

    EXPECT_EQ(after.original_path, before.original_path);
    EXPECT_EQ(after.sha256, before.sha256);
    EXPECT_EQ(after.size, before.size);
    EXPECT_EQ(after.reason, before.reason);
    EXPECT_EQ(after.moved_at, before.moved_at);
    EXPECT_EQ(after.created_at, before.created_at);
    EXPECT_EQ(after.changed_at, before.changed_at);
    EXPECT_EQ(after.attributes, before.attributes);
    EXPECT_EQ(after.download_note, before.download_note);
    EXPECT_EQ(after.key, before.key);
}

TEST(QuarantineRecord, RefusesOtherFiles)
{
    const std::string text = "MZ this is a program, not a quarantine file";
    const Bytes bytes(text.begin(), text.end());

    EXPECT_THROW(static_cast<void>(ice::read_record_size(bytes)), DamagedData);
    EXPECT_THROW(static_cast<void>(ice::read_record_size({})), DamagedData);
}

TEST(QuarantineRecord, RefusesAnAbsurdLength)
{
    Bytes bytes = ice::to_bytes(example());
    std::fill(bytes.begin() + 8, bytes.begin() + 12, static_cast<std::uint8_t>(0xFF));

    EXPECT_THROW(static_cast<void>(ice::read_record_size(bytes)), DamagedData);
}

TEST(QuarantineRecord, NoticesWhenSomethingIsMissing)
{
    const Bytes bytes = ice::to_bytes(example());
    const std::span<const std::uint8_t> record = std::span(bytes).subspan(ice::start_size);

    for (std::size_t length = 0; length < record.size(); ++length) {
        EXPECT_THROW(static_cast<void>(ice::read_record(record.first(length))), DamagedData);
    }
}

// Random damage may give a wrong record, but it must never crash. The memory
// checks on Linux would notice a read outside the data.
TEST(QuarantineRecord, SurvivesRandomDamage)
{
    const Bytes bytes = ice::to_bytes(example());
    std::minstd_rand random(1); // always the same numbers, so a failure can be repeated

    for (int round = 0; round < 20'000; ++round) {
        Bytes damaged(bytes.begin() + ice::start_size, bytes.end());
        for (int i = 0; i < 4; ++i) {
            damaged[random() % damaged.size()] = static_cast<std::uint8_t>(random());
        }
        try {
            static_cast<void>(ice::read_record(damaged));
        } catch (const DamagedData&) {
            // expected most of the time
        }
    }
}

TEST(Scramble, HidesTheContentsAndGivesThemBack)
{
    const std::string text = "MZ this could be a program that must not run in quarantine";
    const Bytes original(text.begin(), text.end());
    const ice::ScrambleKey key = [] {
        ice::ScrambleKey made{};
        std::iota(made.begin(), made.end(), static_cast<std::uint8_t>(1));
        return made;
    }();

    Bytes whole = original;
    ice::scramble(whole, key, 0);
    EXPECT_NE(whole, original);

    // In pieces of any size, the result has to be the same.
    Bytes pieces = original;
    ice::scramble(std::span(pieces).first(7), key, 0);
    ice::scramble(std::span(pieces).subspan(7), key, 7);
    EXPECT_EQ(pieces, whole);

    ice::scramble(whole, key, 0);
    EXPECT_EQ(whole, original);
}

} // namespace
