// SPDX-License-Identifier: GPL-3.0-or-later
//
// PKWARE describes all of them in its APPNOTE.TXT.
#include "ice/old_methods.h"

#include <algorithm>
#include <array>
#include <bit>
#include <optional>
#include <span>

namespace ice {
namespace {

using Bytes = std::vector<std::uint8_t>;

// Reads bit by bit. The first one is at the lowest place of a byte.
class Bits {
public:
    explicit Bits(ByteStream& packed) : packed_(packed) {}

    // Up to 16 of them, as a number.
    [[nodiscard]] unsigned take(unsigned count)
    {
        for (; count_ < count; count_ += 8) {
            const std::span<const std::uint8_t> bytes = packed_.peek();
            if (bytes.empty()) {
                is_cut_off_ = true;
            } else {
                bits_ |= static_cast<unsigned>(bytes.front()) << count_;
                packed_.skip(1);
            }
        }
        const unsigned result = bits_ & ((1U << count) - 1);
        bits_ >>= count;
        count_ -= count;
        return result;
    }

    [[nodiscard]] std::uint8_t take_byte() { return static_cast<std::uint8_t>(take(8)); }

    // Whether somebody has asked for more than there is. The bits after the end are all zero.
    [[nodiscard]] bool is_cut_off() const noexcept { return is_cut_off_; }

private:
    ByteStream& packed_;
    unsigned bits_ = 0; // that nobody has taken yet
    unsigned count_ = 0;
    bool is_cut_off_ = false;
};

// Before the first byte, there are only zeros.
void copy(Bytes& bytes, std::size_t distance, std::size_t length)
{
    for (; length > 0; --length) {
        const std::uint8_t byte = distance <= bytes.size() ? bytes[bytes.size() - distance] : 0;
        bytes.push_back(byte);
    }
}

// Frequent values have a short code, and rare ones have up to 16 bits.
class Codes {
public:
    // The data only has the length of each code. Gives false if they make no sense.
    [[nodiscard]] bool read(Bits& bits, std::size_t count)
    {
        std::size_t value = 0;
        for (unsigned left = bits.take(8) + 1; left > 0; --left) {
            const unsigned length = bits.take(4) + 1;
            for (unsigned times = bits.take(4) + 1; times > 0; --times) {
                values_[length].push_back(static_cast<std::uint8_t>(value));
                ++value;
            }
        }
        // The longest codes are the first ones, starting with 0. All of them together have to use
        // up every possible number.
        std::size_t next = 0;
        for (unsigned length = longest; length > 0; --length) {
            const std::size_t used = values_[length].size();
            if (used > 0 && next % (std::size_t{1} << (longest - length)) != 0) {
                return false;
            }
            first_[length] = next >> (longest - length);
            next += used << (longest - length);
        }
        return value == count && next == std::size_t{1} << longest;
    }

    // Reads a code, and gives the value that it stands for.
    [[nodiscard]] unsigned next(Bits& bits) const
    {
        std::size_t code = 0;
        for (unsigned length = 1;; ++length) {
            code = code << 1 | bits.take(1);
            const std::vector<std::uint8_t>& values = values_[length];
            // Every code fits somewhere, see above.
            if (length == longest ||
                (code >= first_[length] && code - first_[length] < values.size())) {
                return values[values.size() - 1 - (code - first_[length])];
            }
        }
    }

private:
    static constexpr unsigned longest = 16;

    // For every length, the values that have a code like that, and the lowest code. The last value
    // has the lowest one.
    std::array<std::vector<std::uint8_t>, longest + 1> values_{};
    std::array<std::size_t, longest + 1> first_{};
};

} // namespace

// Every byte that is likely after the last one has a short code. And the data has a mark in it that
// stands for a copy of something that came before.
Bytes unpack_reduced(ByteStream& packed, std::size_t size, unsigned factor)
{
    constexpr std::uint8_t mark = 144;
    Bits bits(packed);
    std::array<Bytes, 256> likely; // after each of all possible bytes
    for (std::size_t last = likely.size(); last > 0; --last) {
        for (unsigned left = bits.take(6); left > 0; --left) {
            likely[last - 1].push_back(bits.take_byte());
        }
    }
    std::uint8_t last = 0;
    const auto next = [&bits, &likely, &last] {
        const Bytes& choice = likely[last];
        if (choice.empty() || bits.take(1) != 0) {
            last = bits.take_byte();
        } else {
            const auto length = static_cast<unsigned>(std::bit_width(choice.size() - 1));
            const std::size_t place = bits.take(std::max(length, 1U));
            last = place < choice.size() ? choice[place] : std::uint8_t{0};
        }
        return last;
    };

    const unsigned bits_for_length = 8 - factor;
    const unsigned most = (1U << bits_for_length) - 1;
    Bytes result;
    while (result.size() < size) {
        const std::uint8_t byte = next();
        const std::uint8_t value = byte == mark ? next() : std::uint8_t{0};
        if (value == 0) {
            if (bits.is_cut_off()) {
                break;
            }
            result.push_back(byte);
            continue;
        }
        std::size_t length = value & most;
        if (length == most) {
            length += next();
        }
        const std::size_t distance = (std::size_t{value} >> bits_for_length) * 256 + next() + 1;
        if (bits.is_cut_off()) {
            break;
        }
        copy(result, distance, length + 3);
    }
    result.resize(std::min(result.size(), size));
    return result;
}

// There is a list of texts. Every new one is an old one with one more byte at its end.
Bytes unpack_shrunk(ByteStream& packed, std::size_t size)
{
    constexpr unsigned longest_code = 13;
    constexpr unsigned order = 256; // the next code isn't a text, but says what to do
    constexpr unsigned first_new = 257;
    struct Text {
        unsigned parent = order; // the same text without its last byte
        std::uint8_t last = 0;
        [[nodiscard]] bool is_known() const noexcept { return parent != order; }
    };
    std::vector<Text> texts(std::size_t{1} << longest_code);

    Bits bits(packed);
    unsigned code_length = 9;
    std::size_t next_free = first_new;
    unsigned last_code = bits.take(code_length);
    if (size == 0 || last_code >= order || bits.is_cut_off()) {
        return {};
    }
    auto first_byte = static_cast<std::uint8_t>(last_code); // of the last text
    Bytes result{first_byte};
    Bytes text;
    while (result.size() < size) {
        const unsigned code = bits.take(code_length);
        if (code == order) {
            const unsigned what = bits.take(code_length);
            if (what == 1 && code_length < longest_code) {
                ++code_length;
            } else if (what == 2) {
                // The list is full, so it forgets every text that no other one starts with.
                std::vector<bool> is_parent(texts.size());
                for (const Text& one : texts) {
                    is_parent[one.parent] = true;
                }
                for (std::size_t i = first_new; i < texts.size(); ++i) {
                    if (!is_parent[i]) {
                        texts[i] = Text();
                    }
                }
                next_free = first_new;
            } else {
                break; // nobody knows this order
            }
            continue;
        }
        if (bits.is_cut_off()) {
            break;
        }
        // Follow the text from its end to its start. If it isn't on the list, it's the next one
        // that comes there: the last text, with its own first byte at the end.
        text.clear();
        unsigned place = code;
        while (place >= first_new && text.size() < texts.size()) {
            const bool is_known = texts[place].is_known();
            text.push_back(is_known ? texts[place].last : first_byte);
            place = is_known ? texts[place].parent : last_code;
        }
        if (place >= order) {
            break; // it goes round in circles
        }
        first_byte = static_cast<std::uint8_t>(place);
        text.push_back(first_byte);
        result.insert(result.end(), text.rbegin(), text.rend());

        while (next_free < texts.size() && texts[next_free].is_known()) {
            ++next_free;
        }
        if (next_free < texts.size()) {
            texts[next_free] = {last_code, first_byte};
        }
        last_code = code;
    }
    result.resize(std::min(result.size(), size));
    return result;
}

// Single bytes and copies, like in DEFLATE, but with other codes.
Bytes unpack_imploded(ByteStream& packed, std::size_t size, bool has_large_window,
                      bool has_codes_for_bytes)
{
    Bits bits(packed);
    Codes bytes;
    Codes lengths;
    Codes distances;
    if ((has_codes_for_bytes && !bytes.read(bits, 256)) || !lengths.read(bits, 64) ||
        !distances.read(bits, 64)) {
        return {};
    }
    constexpr unsigned longest = 63; // the rest of a longer one comes after it
    const unsigned shortest = has_codes_for_bytes ? 3 : 2;
    const unsigned low_bits = has_large_window ? 7 : 6;
    Bytes result;
    while (result.size() < size) {
        if (bits.take(1) != 0) {
            const unsigned byte = has_codes_for_bytes ? bytes.next(bits) : bits.take(8);
            if (bits.is_cut_off()) {
                break;
            }
            result.push_back(static_cast<std::uint8_t>(byte));
            continue;
        }
        const unsigned low = bits.take(low_bits);
        const unsigned distance = distances.next(bits) << low_bits | low;
        unsigned length = lengths.next(bits);
        if (length == longest) {
            length += bits.take(8);
        }
        if (bits.is_cut_off()) {
            break;
        }
        copy(result, distance + 1, length + shortest);
    }
    result.resize(std::min(result.size(), size));
    return result;
}

} // namespace ice
