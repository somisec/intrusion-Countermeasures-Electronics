// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/inflate.h"

#include "ice/contents.h"
#include "packed_data.h"
#include "test_zip.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using ice::Inflater;
using Kind = Inflater::Kind;
using State = Inflater::State;

struct Unpacked {
    std::string text;
    State state = State::going_on;
    std::uint64_t packed_bytes = 0; // that belong to it
};

// Unpacks everything. `step` is how much it unpacks at once.
Unpacked unpack(std::string_view packed, Kind kind = Kind::deflate, std::size_t step = 100'000)
{
    ice::MemoryContents contents(
        {reinterpret_cast<const std::uint8_t*>(packed.data()), packed.size()});
    ice::ByteStream stream(contents, 0, packed.size());
    Inflater inflater(kind);
    std::vector<std::uint8_t> buffer(Inflater::window + step);
    std::size_t used = 0;
    Unpacked result;
    while (inflater.state() == State::going_on) {
        if (used > Inflater::window) {
            std::copy(buffer.begin() + static_cast<std::ptrdiff_t>(used - Inflater::window),
                      buffer.begin() + static_cast<std::ptrdiff_t>(used), buffer.begin());
            used = Inflater::window;
        }
        const std::size_t end = inflater.unpack(stream, std::span(buffer).first(used + step), used);
        result.text.append(buffer.begin() + static_cast<std::ptrdiff_t>(used),
                           buffer.begin() + static_cast<std::ptrdiff_t>(end));
        used = end;
    }
    result.state = inflater.state();
    result.packed_bytes = stream.place() - inflater.unused_bytes();
    return result;
}

std::string from_hex(std::string_view hex)
{
    std::string bytes;
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        bytes += static_cast<char>(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16));
    }
    return bytes;
}

// Other programs have packed these.
TEST(Inflate, UnpacksWhatZlibHasPacked)
{
    const std::string hello = "hello hello hello hello";
    const std::string shells = "She sells sea shells by the sea shore. The shells that she sells "
                               "are sea shells, I'm sure.";
    // One block of every kind: with the usual codes, stored, and with its own codes.
    const std::string usual = from_hex("cb48cdc9c957c8402701");
    const std::string stored = from_hex("011700e8ff68656c6c6f2068656c6c6f2068656c6c6f2068656c6c6f");
    const std::string own =
        from_hex("0bce4855284ecdc9290692890ac519606652a54209581c24925f94aaa71002"
                 "e242244b32124b406ca8b6c4a25424ad3a0a9eeab90ac5a545a97a00");

    EXPECT_EQ(unpack(usual).text, hello);
    EXPECT_EQ(unpack(stored).text, hello);
    EXPECT_EQ(unpack(own).text, shells);
    for (const std::string& packed : {usual, stored, own}) {
        const Unpacked result = unpack(packed + "something else");
        EXPECT_EQ(result.state, State::finished);
        EXPECT_EQ(result.packed_bytes, packed.size());
    }
}

// Rare bytes get long codes, up to 15 bits. Most of those aren't in the fast table.
TEST(Inflate, KnowsLongCodes)
{
    // If every byte is more frequent than the last two together, all codes have different lengths.
    std::string expected;
    std::size_t now = 1;
    std::size_t after = 1;
    for (char value = 0; value < 15; ++value) {
        expected += std::string(now, value);
        now = std::exchange(after, now + after + 1);
    }

    const Unpacked result = unpack(read_packed_file("long-codes.deflate"));
    EXPECT_EQ(result.state, State::finished);
    EXPECT_TRUE(result.text == expected);
}

// There are 29 codes for the length of a copy, and 30 for how far it goes back.
TEST(Inflate, KnowsEveryCode)
{
    const Unpacked result = unpack(read_packed_file("every-code.deflate"));
    EXPECT_EQ(result.state, State::finished);
    EXPECT_TRUE(result.text == many_copies(1000));
}

// Windows uses this for files over 2 GB, and most other programs can't unpack it. One copy in here
// goes back further than DEFLATE allows, and another one is longer.
TEST(Inflate, KnowsDeflate64)
{
    Numbers numbers(7);
    std::string random;
    for (int i = 0; i < 1000; ++i) {
        random += static_cast<char>(numbers.next() & 0xFF);
    }
    const std::string packed = read_packed_file("far.deflate64");

    const Unpacked result = unpack(packed, Kind::deflate64);
    EXPECT_EQ(result.state, State::finished);
    EXPECT_TRUE(result.text == random + std::string(50'000, '\0') + random);
    EXPECT_EQ(result.packed_bytes, packed.size());

    EXPECT_NE(unpack(packed, Kind::deflate).text, result.text);
}

// The buffer can be full at any place: in the middle of a copy, or right after a byte.
TEST(Inflate, DoesTheSameInSmallSteps)
{
    TestDeflate data;
    data.block(TestDeflate::usual_codes, false).text("ab").repeat_last_byte().text("c");
    data.symbol(257).code(3, 5); // go back by 4, and repeat 3 bytes
    data.end().block(TestDeflate::stored, false).size_of_stored_block(5);
    data.number('1', 8).number('2', 8).number('3', 8).number('4', 8).number('5', 8);
    data.block(TestDeflate::usual_codes).text("the end").end();
    const std::string expected = 'a' + std::string(259, 'b') + "cbbb12345the end";

    for (const std::size_t step :
         {1U, 2U, 3U, 7U, 100U, 258U, 259U, 260U, 261U, 262U, 263U, 264U, 265U, 1000U}) {
        const Unpacked result = unpack(data.bytes(), Kind::deflate, step);
        EXPECT_EQ(result.state, State::finished) << step;
        EXPECT_EQ(result.text, expected) << step;
    }
    const std::string packed = read_packed_file("far.deflate64");
    EXPECT_TRUE(unpack(packed, Kind::deflate64, 1).text == unpack(packed, Kind::deflate64).text);
}

// Whatever is missing, everything before that place is still right.
TEST(Inflate, NoticesThatTheEndIsMissing)
{
    for (const auto& [file, kind] : {std::pair{"long-codes.deflate", Kind::deflate},
                                     std::pair{"far.deflate64", Kind::deflate64}}) {
        const std::string packed = read_packed_file(file);
        const std::string expected = unpack(packed, kind).text;
        for (std::size_t size = 0; size < packed.size(); ++size) {
            const Unpacked result = unpack(packed.substr(0, size), kind);
            ASSERT_EQ(result.state, State::damaged) << size;
            ASSERT_TRUE(expected.starts_with(result.text)) << size;
        }
    }
}

TEST(Inflate, RefusesWhatMakesNoSense)
{
    using enum TestDeflate::Type;
    const auto start = [](TestDeflate::Type type) { return TestDeflate().block(type); };

    // Nothing is 2 bytes before the second byte.
    EXPECT_EQ(unpack(start(usual_codes).text("a").symbol(257).code(1, 5).end().bytes()).state,
              State::damaged);
    // These codes exist, but they stand for nothing.
    EXPECT_EQ(unpack(start(usual_codes).text("a").symbol(286).end().bytes()).state, State::damaged);
    EXPECT_EQ(unpack(start(usual_codes).text("a").symbol(257).code(30, 5).end().bytes()).state,
              State::damaged);
    const Unpacked after_a_wrong_block =
        unpack(TestDeflate().block(no_such_type, false).block(usual_codes).text("a").end().bytes());
    EXPECT_EQ(after_a_wrong_block.state, State::damaged);
    EXPECT_EQ(after_a_wrong_block.text, "");
    // A stored block has its size twice.
    EXPECT_EQ(unpack(from_hex("010100feff61")).state, State::finished);
    EXPECT_EQ(unpack(from_hex("010100ffff61")).state, State::damaged);
    // All 19 codes have only one bit, but there are just two of those.
    TestDeflate too_many = start(own_codes).number(0, 10).number(15, 4);
    for (int i = 0; i < 19; ++i) {
        too_many.number(1, 3);
    }
    EXPECT_EQ(unpack(too_many.number(0, 32).bytes()).state, State::damaged);
}

// Otherwise, nobody could stop it for a long time.
TEST(Inflate, ComesBackIfNothingComesOut)
{
    TestDeflate data;
    for (int i = 0; i < 100'000; ++i) {
        data.block(TestDeflate::usual_codes, false).end();
    }
    data.block(TestDeflate::usual_codes).text("a").end();
    const std::string packed = data.bytes();

    ice::MemoryContents contents(
        {reinterpret_cast<const std::uint8_t*>(packed.data()), packed.size()});
    ice::ByteStream stream(contents, 0, packed.size());
    Inflater inflater(Kind::deflate);
    std::vector<std::uint8_t> buffer(10);
    int calls = 1;
    for (; inflater.unpack(stream, buffer, 0) == 0; ++calls) {
        ASSERT_EQ(inflater.state(), State::going_on);
    }
    EXPECT_GT(calls, 10);
    EXPECT_LT(calls, 1000);
    EXPECT_EQ(inflater.blocks(), 100'001U);
    EXPECT_EQ(buffer[0], 'a');
    EXPECT_EQ(inflater.state(), State::finished);
}

} // namespace
