// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random data at the part that unpacks files. If zlib is on this PC, both have to say the
// same about everything that zlib can unpack.
#include "ice/contents.h"
#include "ice/inflate.h"
#include "ice/unpacked_contents.h"

#ifdef ICE_COMPARE_WITH_ZLIB
#include <zlib.h>
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <source_location>
#include <span>
#include <vector>

namespace {

using ice::Inflater;
using Bytes = std::vector<std::uint8_t>;

constexpr std::size_t most_bytes = 300'000;

void check(bool is_true, std::source_location place = std::source_location::current())
{
    if (!is_true) {
        std::fprintf(stderr, "The check in line %u failed\n", static_cast<unsigned>(place.line()));
        std::abort();
    }
}

struct Unpacked {
    Bytes bytes;
    Inflater::State state = Inflater::State::going_on;
    std::uint64_t end = 0; // of the packed data
};

// `step` is how much it unpacks at once.
Unpacked unpack(std::span<const std::uint8_t> packed, Inflater::Kind kind, std::size_t step)
{
    ice::MemoryContents contents(packed);
    ice::ByteStream stream(contents, 0, packed.size());
    Inflater inflater(kind);
    Unpacked result;
    for (std::size_t used = 0; used < most_bytes && inflater.state() == Inflater::State::going_on;
         used = result.bytes.size()) {
        result.bytes.resize(used + step);
        result.bytes.resize(inflater.unpack(stream, result.bytes, used));
    }
    result.state = inflater.state();
    result.end = stream.place() - inflater.unused_bytes();
    return result;
}

void compare_with_zlib([[maybe_unused]] std::span<const std::uint8_t> packed,
                       [[maybe_unused]] const Unpacked& ours)
{
#ifdef ICE_COMPARE_WITH_ZLIB
    Bytes theirs(ours.bytes.size() + 1000);
    z_stream stream{};
    check(inflateInit2(&stream, -MAX_WBITS) == Z_OK);
    stream.next_in = const_cast<Bytef*>(packed.data());
    stream.avail_in = static_cast<uInt>(packed.size());
    stream.next_out = theirs.data();
    stream.avail_out = static_cast<uInt>(theirs.size());
    const int result = inflate(&stream, Z_FINISH);
    theirs.resize(stream.total_out);
    const std::uint64_t end = stream.total_in;
    inflateEnd(&stream);

    // ICE also unpacks some things that zlib refuses.
    if (result == Z_STREAM_END) {
        check(ours.state == Inflater::State::finished);
        check(ours.bytes == theirs);
        check(ours.end == end);
    }
#endif
}

// A parser reads parts of a file in any order. They have to be the same as the first time.
void jump_around(std::span<const std::uint8_t> packed, Inflater::Kind kind, const Unpacked& all,
                 std::span<const std::uint8_t> places)
{
    ice::MemoryContents archive(packed);
    ice::UnpackingWork work(std::uint64_t{1} << 40);
    ice::UnpackedContents contents(archive, 0, kind, 1000, work,
                                   {.new_bytes = 5000, .bookmarks = 4});
    std::uint8_t block[600];
    const auto read_and_check = [&](std::size_t place) {
        const std::size_t count = contents.read(place, block);
        const std::size_t expected =
            place < all.bytes.size() ? std::min(sizeof(block), all.bytes.size() - place) : 0;
        check(count == expected);
        check(std::equal(block, block + count,
                         all.bytes.begin() + static_cast<std::ptrdiff_t>(count > 0 ? place : 0)));
    };
    for (std::size_t place = 0; place <= all.bytes.size(); place += sizeof(block)) {
        read_and_check(place);
    }
    check(contents.size() == all.bytes.size());
    check(contents.is_damaged() == (all.state == Inflater::State::damaged));
    check(contents.end_in_archive() == all.end);
    for (const std::uint8_t place : places) {
        read_and_check(all.bytes.size() * place / 250);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 2) {
        return 0;
    }
    const auto kind = data[0] % 2 == 0 ? Inflater::Kind::deflate : Inflater::Kind::deflate64;
    const std::size_t step = 1 + std::size_t{data[1]} * 100;
    const std::span<const std::uint8_t> packed(data + 2, size - 2);

    const Unpacked all = unpack(packed, kind, most_bytes);
    if (all.state == Inflater::State::going_on) {
        return 0; // that's too much for this
    }
    const Unpacked in_steps = unpack(packed, kind, step);
    check(in_steps.state == all.state);
    check(in_steps.bytes == all.bytes);
    if (kind == Inflater::Kind::deflate) {
        compare_with_zlib(packed, all);
    }
    jump_around(packed, kind, all, packed.last(std::min<std::size_t>(packed.size(), 10)));
    return 0;
}
