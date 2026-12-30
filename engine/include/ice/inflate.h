// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/contents.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace ice {

// Reads one part of a file, from its start to its end.
class ByteStream {
public:
    // The contents have to stay in memory as long as this is in use.
    ByteStream(Contents& contents, std::uint64_t start, std::uint64_t end)
        : contents_(contents), piece_start_(start), end_(end)
    {
    }

    // The next bytes, or nothing at the end. They stay in memory until the next call.
    [[nodiscard]] std::span<const std::uint8_t> peek();

    // Goes on after some of these bytes.
    void skip(std::size_t count) noexcept { used_ += count; }

    // Where the next byte is in the file.
    [[nodiscard]] std::uint64_t place() const noexcept { return piece_start_ + used_; }
    void go_to(std::uint64_t place) noexcept;

private:
    Contents& contents_;
    std::vector<std::uint8_t> piece_;
    std::uint64_t piece_start_;
    std::size_t used_ = 0;         // of this piece
    std::size_t next_size_ = 4096; // most files are small, so the pieces start small and get larger
    std::uint64_t end_;
};

// Unpacks data that is packed with DEFLATE (RFC 1951). Nearly every ZIP file uses that.
//
// Packed data has two kinds of things in it: single bytes, and copies of something that came
// before, such as "go back 500 bytes and repeat 20 of them". Frequent ones have a short code,
// and rare ones have a long one. The data comes in blocks, and each of them can have other codes.
//
// A copy of this object is a bookmark: with the bytes before that place, it can go on from there.
class Inflater {
public:
    // Windows also knows Deflate64, and uses it for files over 2 GB. Its copies can be longer,
    // and they can come from further back.
    enum class Kind : std::uint8_t { deflate, deflate64 };

    // How far a copy can go back.
    static constexpr std::size_t window = 64 * 1024;

    explicit Inflater(Kind kind) noexcept : kind_(kind) {}

    // Unpacks the next part into `buffer`, from `start` on, and gives the end of the new part.
    // The buffer has to begin with what came last: at least `window` bytes, or everything so far.
    //
    // The new part can be shorter than the buffer, and even empty. That's either the end of the
    // data, or it has so many blocks that it's time to ask whether this should go on.
    [[nodiscard]] std::size_t unpack(ByteStream& packed, std::span<std::uint8_t> buffer,
                                     std::size_t start);

    enum class State : std::uint8_t {
        going_on,
        finished,
        damaged, // it makes no sense from here on, or it ends too early
    };
    [[nodiscard]] State state() const noexcept { return state_; }

    // How many blocks there were so far. A normal one has at least a few thousand bytes, but
    // somebody can make lots of blocks with nothing in them, and they take time as well.
    [[nodiscard]] std::uint64_t blocks() const noexcept { return blocks_; }

    // How many bytes it has taken from the packed data without a use for them.
    [[nodiscard]] unsigned unused_bytes() const noexcept
    {
        return bit_count_ > missing_bits_ ? (bit_count_ - missing_bits_) / 8 : 0;
    }

private:
    // What a code stands for.
    struct Symbol {
        enum class Kind : std::uint8_t { nothing, byte, number, end };

        Kind kind = Kind::nothing;
        std::uint8_t code_length = 0; // in bits
        std::uint8_t more_bits = 0;   // they come after the code, and are added to the number
        std::uint16_t value = 0;      // the byte, or the smallest number
    };
    struct Meaning;

    // The codes of a block. None of them is the start of another one.
    class Codes {
    public:
        // To know all codes, it's enough to know their lengths. Gives false if there can't be so
        // many short ones. `meaning` says what each of them stands for.
        [[nodiscard]] bool set(std::span<const std::uint8_t> lengths,
                               std::span<const Symbol> meaning) noexcept;

        // Finds the code that these bits start with. If there is none, it gives `nothing`.
        [[nodiscard]] Symbol find(std::uint64_t bits) const noexcept
        {
            const Symbol symbol = short_ones_[bits % short_ones_.size()];
            return symbol.code_length != 0 ? symbol : find_long_one(bits);
        }

    private:
        static constexpr unsigned longest = 15;
        static constexpr unsigned longest_short_one = 10;

        [[nodiscard]] Symbol find_long_one(std::uint64_t bits) const noexcept;

        // For everything that the next bits can be, the code that they start with. With 15 bits
        // for the long codes, too, this would be so large that it takes too long to fill it.
        std::array<Symbol, 1 << longest_short_one> short_ones_{};

        // All symbols in the order of their codes. For every length, there is the place of the
        // first symbol, its code, and the end of the codes with this length.
        std::array<Symbol, 288> symbols_{};
        std::array<std::uint16_t, longest + 1> place_{};
        std::array<std::uint32_t, longest + 1> first_{};
        std::array<std::uint32_t, longest + 1> end_{};
    };

    class BitReader;

    void start_block(BitReader& bits);
    void end_block() noexcept;
    [[nodiscard]] bool read_codes(BitReader& bits);
    [[nodiscard]] std::size_t copy_stored(BitReader& bits, std::span<std::uint8_t> buffer,
                                          std::size_t place);
    [[nodiscard]] std::size_t follow_codes(BitReader& bits, std::span<std::uint8_t> buffer,
                                           std::size_t place);

    enum class Block : std::uint8_t { none, stored, coded };

    Kind kind_;
    State state_ = State::going_on;
    Block block_ = Block::none;
    bool is_last_block_ = false;
    std::uint64_t blocks_ = 0;

    std::uint64_t bits_ = 0; // that it has already taken from the packed data
    unsigned bit_count_ = 0;
    unsigned missing_bits_ = 0; // if the data ends too early, there are zeros instead

    std::size_t left_ = 0;     // of a stored block, or of a copy that didn't fit in the buffer
    std::size_t distance_ = 0; // of that copy

    Codes codes_; // for bytes, and for the lengths of copies
    Codes distances_;
};

} // namespace ice
