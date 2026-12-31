// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/old_methods.h"

#include "ice/contents.h"
#include "ice/zip_reader.h"
#include "packed_data.h"
#include "test_zip.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ice::ByteStream;
using ice::ZipEntry;
using Unpack = std::function<std::vector<std::uint8_t>(ByteStream&, std::size_t)>;

struct Result {
    std::string text;
    std::uint64_t packed_bytes = 0; // that belong to it
};

Result unpack(std::string_view packed, std::size_t size, const Unpack& method)
{
    ice::MemoryContents contents(
        {reinterpret_cast<const std::uint8_t*>(packed.data()), packed.size()});
    ByteStream stream(contents, 0, packed.size());
    const std::vector<std::uint8_t> bytes = method(stream, size);
    return {{bytes.begin(), bytes.end()}, stream.place()};
}

// The only file in one of the archives from tests/packed.
struct PackedFile {
    std::string packed;
    std::string expected;
    Unpack method;
};

PackedFile open(const std::string& name)
{
    const std::string archive = read_packed_file(name);
    ice::MemoryContents contents(
        {reinterpret_cast<const std::uint8_t*>(archive.data()), archive.size()});
    const std::unique_ptr<ice::ZipReader> reader = ice::ZipReader::open(contents, name);
    const ZipEntry entry = reader->next().value();
    PackedFile file;
    file.packed = archive.substr(entry.start.value(), entry.packed_size);
    if (entry.method == ZipEntry::shrink) {
        file.expected = many_copies(1400);
        file.method = ice::unpack_shrunk;
    } else {
        file.expected = many_copies(300);
        file.method = [entry](ByteStream& packed, std::size_t size) {
            return entry.method == ZipEntry::implode
                       ? ice::unpack_imploded(packed, size, (entry.flags & 2) != 0,
                                              (entry.flags & 4) != 0)
                       : ice::unpack_reduced(packed, size, entry.method - 1U);
        };
    }
    EXPECT_EQ(entry.size, file.expected.size());
    return file;
}

class OldMethods : public testing::TestWithParam<const char*> {};

TEST_P(OldMethods, UnpackEverything)
{
    const PackedFile file = open(GetParam());
    const Result result = unpack(file.packed + "something else", file.expected.size(), file.method);
    EXPECT_TRUE(result.text == file.expected);
    EXPECT_EQ(result.packed_bytes, file.packed.size());

    // The archive can say anything about the size.
    for (const std::size_t size : {std::size_t{0}, std::size_t{1}, file.expected.size() - 1}) {
        EXPECT_EQ(unpack(file.packed, size, file.method).text, file.expected.substr(0, size));
    }
}

// Whatever is missing, everything before that place is still right.
TEST_P(OldMethods, NoticeThatTheEndIsMissing)
{
    const PackedFile file = open(GetParam());
    for (std::size_t size = 0; size < file.packed.size(); size += file.packed.size() / 100) {
        const std::string text =
            unpack(file.packed.substr(0, size), file.expected.size(), file.method).text;
        ASSERT_LT(text.size(), file.expected.size()) << size;
        ASSERT_TRUE(file.expected.starts_with(text)) << size;
    }
    EXPECT_LT(unpack(file.packed, file.expected.size() + 1000, file.method).text.size(),
              file.expected.size() + 1000);
}

INSTANTIATE_TEST_SUITE_P(FromFiles, OldMethods,
                         testing::Values("shrink.zip", "reduce-1.zip", "reduce-2.zip",
                                         "reduce-3.zip", "reduce-4.zip", "implode-0.zip",
                                         "implode-2.zip", "implode-4.zip", "implode-6.zip"),
                         [](const auto& file) {
                             std::string name = file.param;
                             name.resize(name.size() - 4);
                             std::erase(name, '-');
                             return name;
                         });

TEST(Shrink, CanUseATextBeforeItIsOnTheList)
{
    // After "a" and "b", the list has "ab". 258 comes next: "b" and then its own first byte.
    TestDeflate data;
    data.number('a', 9).number('b', 9).number(258, 9);
    EXPECT_EQ(unpack(data.bytes(), 4, ice::unpack_shrunk).text, "abbb");
}

TEST(Shrink, StopsWhereItMakesNoSense)
{
    const auto unpack_codes = [](const std::vector<unsigned>& codes) {
        TestDeflate data;
        for (const unsigned code : codes) {
            data.number(code, 9);
        }
        return unpack(data.bytes(), 100, ice::unpack_shrunk).text;
    };
    EXPECT_EQ(unpack_codes({300, 'a'}), "");          // it can't start with a text that isn't there
    EXPECT_EQ(unpack_codes({'a', 256, 3, 'b'}), "a"); // there is no such order
    // The list is empty after the order 2, but these codes are from before.
    EXPECT_EQ(unpack_codes({'a', 'b', 256, 2, 'c'}), "abc");
    EXPECT_TRUE(unpack_codes({'a', 'b', 257, 256, 2, 500, 501, 500}).starts_with("abab"));
}

TEST(Implode, RefusesCodesThatMakeNoSense)
{
    const auto unpack_with = [](std::string_view lengths) {
        const std::string packed = std::string(lengths) + std::string(100, '\xFF');
        return unpack(packed, 10,
                      [](ByteStream& stream, std::size_t size) {
                          return ice::unpack_imploded(stream, size, false, false);
                      })
            .text;
    };
    using std::string_view_literals::operator""sv;
    // 64 codes with 6 bits each, twice. After that, every byte comes as it is.
    EXPECT_EQ(unpack_with("\3\xF5\xF5\xF5\xF5\3\xF5\xF5\xF5\xF5"sv), std::string(10, '\xFF'));
    EXPECT_EQ(unpack_with("\3\xF5\xF5\xF5\xF5\2\xF5\xF5\xF5"sv), "");         // too few
    EXPECT_EQ(unpack_with("\3\xF5\xF5\xF5\xF5\4\xF5\xF5\xF5\xF5\xF5"sv), ""); // too many
    EXPECT_EQ(unpack_with("\3\xF5\xF5\xF5\xF5\3\xF5\xF5\xF5\xF6"sv), "");     // some are left over
    EXPECT_EQ(unpack_with("\3\xF5\xF5\xF5\xF5\3\xF5\xF5\xF5\xF4"sv), ""); // there aren't so many
}

} // namespace
