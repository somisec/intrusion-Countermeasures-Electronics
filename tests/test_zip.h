// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "test_program.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Writes data for DEFLATE, bit by bit. It can also be wrong.
class TestDeflate {
public:
    enum Type : unsigned { stored = 0, usual_codes = 1, own_codes = 2, no_such_type = 3 };

    TestDeflate& block(Type type, bool is_last = true)
    {
        return number(is_last ? 1 : 0, 1).number(type, 2);
    }

    TestDeflate& number(unsigned value, unsigned bits)
    {
        for (unsigned i = 0; i < bits; ++i) {
            bit((value >> i & 1) != 0);
        }
        return *this;
    }

    // In a code, the highest bit comes first.
    TestDeflate& code(unsigned value, unsigned bits)
    {
        for (unsigned i = bits; i > 0; --i) {
            bit((value >> (i - 1) & 1) != 0);
        }
        return *this;
    }

    // These four are for a block with the usual codes.
    TestDeflate& symbol(unsigned value)
    {
        if (value < 144) {
            return code(0x30 + value, 8);
        }
        if (value < 256) {
            return code(0x190 + value - 144, 9);
        }
        return value < 280 ? code(value - 256, 7) : code(0xC0 + value - 280, 8);
    }
    TestDeflate& text(std::string_view text)
    {
        for (const char letter : text) {
            symbol(static_cast<unsigned char>(letter));
        }
        return *this;
    }
    TestDeflate& repeat_last_byte() { return symbol(285).code(0, 5); } // 258 times
    TestDeflate& end() { return symbol(256); }

    // The contents of a stored block come after this.
    TestDeflate& size_of_stored_block(unsigned size)
    {
        used_ = 8; // it starts with the next whole byte
        return number(size, 16).number(size ^ 0xFFFF, 16);
    }

    [[nodiscard]] const std::string& bytes() const { return bytes_; }

private:
    void bit(bool is_set)
    {
        if (used_ == 8) {
            bytes_ += '\0';
            used_ = 0;
        }
        const unsigned last = static_cast<unsigned char>(bytes_.back());
        bytes_.back() = static_cast<char>(last | (is_set ? 1U << used_ : 0U));
        ++used_;
    }

    std::string bytes_;
    unsigned used_ = 8; // of the last byte
};

// This isn't good at packing, but any program can unpack the result.
[[nodiscard]] inline std::string deflated(std::string_view text)
{
    return TestDeflate().block(TestDeflate::usual_codes).text(text).end().bytes();
}

// The same byte again and again. This makes it 159 times smaller.
[[nodiscard]] inline std::string deflated_run(char repeated, std::size_t size)
{
    const std::size_t copies = size > 0 ? (size - 1) / 258 : 0;
    TestDeflate data;
    data.block(TestDeflate::usual_codes).text(std::string(size - copies * 258, repeated));
    for (std::size_t i = 0; i < copies; ++i) {
        data.repeat_last_byte();
    }
    return data.end().bytes();
}

// The methods from before 1993, but without packing anything.
[[nodiscard]] inline std::string shrunk(std::string_view text)
{
    TestDeflate data;
    for (const char letter : text) {
        data.number(static_cast<unsigned char>(letter), 9);
    }
    return data.bytes();
}
[[nodiscard]] inline std::string reduced(std::string_view text)
{
    return std::string(192, '\0') + std::string(text); // no byte is likely after another one
}
[[nodiscard]] inline std::string imploded(std::string_view text)
{
    TestDeflate data;
    for (const char letter : text) {
        data.number(1, 1).number(static_cast<unsigned char>(letter), 8);
    }
    const std::string all_codes_have_6_bits = "\3\xF5\xF5\xF5\xF5";
    return all_codes_have_6_bits + all_codes_have_6_bits + data.bytes();
}

// Makes ZIP files, also ones that no normal program would ever make.
struct TestZip {
    static constexpr std::uint16_t stored = 0;
    static constexpr std::uint16_t shrink = 1;
    static constexpr std::uint16_t reduce_4 = 5;
    static constexpr std::uint16_t implode = 6;
    static constexpr std::uint16_t deflate = 8;
    static constexpr std::uint16_t deflate64 = 9;

    // Everything that ICE should ignore has this number, and every file has a comment on the list.
    static constexpr std::uint64_t whatever = 0xEEEE'EEEE'EEEE'EEEE;
    static constexpr std::string_view comment_of_file = "comment of this file";

    static constexpr std::uint16_t with_password = 1;
    static constexpr std::uint16_t size_comes_later = 8;
    static constexpr std::uint16_t utf8 = 0x800;

    // What an archive says about a file. A test can change all of it.
    struct Description {
        std::string name;
        std::uint16_t method = stored;
        std::uint16_t flags = 0;
        std::uint64_t packed_size = 0;
        std::uint64_t size = 0;
        std::string details;
    };
    // Which numbers of a file are too large for their normal place. Then they are in the details.
    // Here, they are really small ones.
    enum class Large : std::uint8_t { nothing, place, everything };

    struct File {
        Description on_list;
        Description own; // the header in front of its contents
        std::string packed;
        std::string after;         // behind its contents
        int times_on_list = 1;     // zip bombs have the same file on their list again and again
        std::int64_t wrong_by = 0; // the place of its header on the list
        Large large = Large::nothing;
    };

    std::string before; // in front of the archive
    std::vector<File> files;
    std::string comment;
    bool has_large_end = false; // archives over 4 GB have one more end for large numbers

    File& add(std::string name, std::string packed, std::uint16_t method, std::uint64_t size)
    {
        const Description description{std::move(name), method, 0, packed.size(), size, ""};
        files.push_back(
            {.on_list = description, .own = description, .packed = std::move(packed), .after = ""});
        return files.back();
    }
    File& add(std::string name, std::string contents)
    {
        const std::size_t size = contents.size();
        return add(std::move(name), std::move(contents), stored, size);
    }
    File& add_deflated(std::string name, std::string_view contents)
    {
        return add(std::move(name), deflated(contents), deflate, contents.size());
    }

    // It isn't really encrypted, but it looks like it: there are 12 bytes more than there should
    // be.
    File& add_with_password(std::string name)
    {
        File& file = add(std::move(name), "xxxxxxxxxxxxsecret", stored, 6);
        file.own.flags = file.on_list.flags = with_password;
        return file;
    }

    [[nodiscard]] std::string build() const
    {
        std::string result;
        std::string list;
        std::size_t listed = 0;
        for (File file : files) {
            std::uint64_t place = result.size() + static_cast<std::uint64_t>(file.wrong_by);
            if (file.large == Large::everything) {
                move_to_details(file.on_list,
                                {&file.on_list.size, &file.on_list.packed_size, &place});
                move_to_details(file.own, {&file.own.size, &file.own.packed_size});
            } else if (file.large == Large::place) {
                move_to_details(file.on_list, {&place});
            }
            for (int i = 0; i < file.times_on_list; ++i) {
                list += to_bytes_of(0x02014B50, 4) + to_bytes_of(20, 2) + middle_of(file.on_list);
                list += to_bytes_of(comment_of_file.size(), 2) + to_bytes_of(whatever, 8);
                list += to_bytes_of(place, 4) + file.on_list.name + file.on_list.details;
                list += comment_of_file;
                ++listed;
            }
            result += to_bytes_of(0x04034B50, 4) + middle_of(file.own);
            result += file.own.name + file.own.details + file.packed + file.after;
        }
        std::uint64_t list_size = list.size();
        std::uint64_t list_place = result.size();
        std::string end;
        if (has_large_end) {
            end = to_bytes_of(0x06064B50, 4) + to_bytes_of(44, 8) + std::string(28, '\xEE');
            end += to_bytes_of(list_size, 8) + to_bytes_of(list_place, 8);
            end += to_bytes_of(0x07064B50, 4) + to_bytes_of(whatever, 4);
            end += to_bytes_of(list_place + list_size, 8) + to_bytes_of(1, 4);
            list_size = list_place = too_large;
        }
        end += to_bytes_of(0x06054B50, 4) + to_bytes_of(whatever, 4);
        end += to_bytes_of(listed, 2) + to_bytes_of(listed, 2);
        end += to_bytes_of(list_size, 4) + to_bytes_of(list_place, 4);
        end += to_bytes_of(comment.size(), 2) + comment;
        return before + result + list + end;
    }

private:
    static constexpr std::uint64_t too_large = 0xFFFFFFFF;

    static void move_to_details(Description& file, const std::vector<std::uint64_t*>& numbers)
    {
        file.details += to_bytes_of(1, 2) + to_bytes_of(8 * numbers.size(), 2);
        for (std::uint64_t* const number : numbers) {
            file.details += to_bytes_of(*number, 8);
            *number = too_large;
        }
    }

    // Both headers of a file have this part.
    [[nodiscard]] static std::string middle_of(const Description& file)
    {
        return to_bytes_of(20, 2) + to_bytes_of(file.flags, 2) + to_bytes_of(file.method, 2) +
               to_bytes_of(whatever, 8) + // time and checksum
               to_bytes_of(file.packed_size, 4) + to_bytes_of(file.size, 4) +
               to_bytes_of(file.name.size(), 2) + to_bytes_of(file.details.size(), 2);
    }
};
