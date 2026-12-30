// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/inflate.h"

#include <algorithm>
#include <bit>
#include <cstring>

namespace ice {
namespace {

// No piece of the packed data is larger than this.
constexpr std::size_t largest_piece = 64 * 1024;

// After so many blocks, unpack() comes back, even if there was nothing in them.
constexpr std::uint64_t most_blocks_at_once = 4096;

// Copies bytes to `place` that are `distance` bytes before it. If the copy is longer than that, it
// repeats itself.
void copy_back(std::span<std::uint8_t> buffer, std::size_t place, std::size_t distance,
               std::size_t length) noexcept
{
    std::uint8_t* const to = buffer.data() + place;
    const std::uint8_t* const from = to - distance;
    constexpr std::size_t at_once = 16;
    if (distance >= at_once && buffer.size() - place >= length + at_once) {
        // Most copies are short, and a fixed number of bytes is faster. At the end, this can copy
        // too many of them, but whatever comes next goes over those.
        for (std::size_t i = 0; i < length; i += at_once) {
            std::memcpy(to + i, from + i, at_once);
        }
    } else if (distance == 1) {
        std::memset(to, *from, length);
    } else {
        for (std::size_t i = 0; i < length; ++i) {
            to[i] = from[i];
        }
    }
}

// In the data, the first bit of a code is the lowest one. To compare codes, it has to be the
// highest one.
constexpr std::uint32_t reverse_15_bits(std::uint64_t bits) noexcept
{
    auto result = static_cast<std::uint32_t>(bits & 0x7FFF);
    result = (result & 0x5555) << 1 | (result >> 1 & 0x5555);
    result = (result & 0x3333) << 2 | (result >> 2 & 0x3333);
    result = (result & 0x0F0F) << 4 | (result >> 4 & 0x0F0F);
    result = (result & 0x00FF) << 8 | (result >> 8 & 0x00FF);
    return result >> 1; // because this was for 16 bits
}

} // namespace

std::span<const std::uint8_t> ByteStream::peek()
{
    if (used_ == piece_.size()) {
        piece_start_ += used_;
        used_ = 0;
        const std::uint64_t left = end_ > piece_start_ ? end_ - piece_start_ : 0;
        piece_.resize(static_cast<std::size_t>(std::min<std::uint64_t>(left, next_size_)));
        piece_.resize(contents_.read(piece_start_, piece_));
        next_size_ = std::min(2 * next_size_, largest_piece);
    }
    return std::span(piece_).subspan(used_);
}

void ByteStream::go_to(std::uint64_t place) noexcept
{
    if (place >= piece_start_ && place - piece_start_ <= piece_.size()) {
        used_ = static_cast<std::size_t>(place - piece_start_);
        return;
    }
    piece_.clear();
    piece_start_ = place;
    used_ = 0;
}

// Takes bits from the packed data.
class Inflater::BitReader {
public:
    BitReader(ByteStream& packed, std::uint64_t bits, unsigned count, unsigned missing)
        : packed_(&packed), piece_(packed.peek()), bits_(bits), count_(count), missing_(missing)
    {
    }

    // Makes sure that there are at least 56 bits. After the end of the data, they are zeros. Gives
    // false if somebody has already used some of those, because then the data is cut off.
    [[nodiscard]] bool fill() { return fill_quickly() || fill_byte_by_byte(); }

    // The same, but it gives false if there are less than 8 bytes left in this piece.
    [[nodiscard]] bool fill_quickly() noexcept
    {
        std::uint64_t next = 0;
        if (piece_.size() - used_ < sizeof(next)) {
            return false;
        }
        static_assert(std::endian::native == std::endian::little);
        std::memcpy(&next, piece_.data() + used_, sizeof(next));
        // This can also bring a part of the byte after the last whole one. It comes again the next
        // time, and it's still the same.
        bits_ |= next << count_;
        const unsigned bytes = (63 - count_) / 8;
        used_ += bytes;
        count_ += bytes * 8;
        return true;
    }

    [[nodiscard]] bool fill_byte_by_byte()
    {
        if (is_cut_off()) {
            return false;
        }
        for (; count_ < 56; count_ += 8) {
            if (has_bytes()) {
                bits_ |= std::uint64_t{piece_[used_]} << count_;
                ++used_;
            } else {
                missing_ += 8;
            }
        }
        return true;
    }

    // The next bits. The first one is at the lowest place.
    [[nodiscard]] std::uint64_t peek() const noexcept { return bits_; }

    void skip(unsigned count) noexcept
    {
        bits_ >>= count;
        count_ -= count;
    }

    // The next bits as a number.
    [[nodiscard]] std::uint32_t take(unsigned count) noexcept
    {
        const auto number = static_cast<std::uint32_t>(bits_ & ((std::uint64_t{1} << count) - 1));
        skip(count);
        return number;
    }

    [[nodiscard]] bool is_cut_off() const noexcept { return count_ < missing_; }

    void skip_to_next_byte() noexcept { skip(count_ % 8); }

    // Takes whole bytes, and gives how many there are. Call skip_to_next_byte() before the first
    // time.
    [[nodiscard]] std::size_t take_bytes(std::span<std::uint8_t> into)
    {
        std::size_t done = 0;
        for (; done < into.size() && count_ > missing_; ++done) {
            into[done] = static_cast<std::uint8_t>(take(8));
        }
        if (done < into.size()) {
            bits_ = 0; // see fill_quickly(). That byte doesn't come again now
        }
        while (done < into.size() && has_bytes()) {
            const std::size_t count = std::min(into.size() - done, piece_.size() - used_);
            std::memcpy(into.data() + done, piece_.data() + used_, count);
            used_ += count;
            done += count;
        }
        return done;
    }

    // Call this at the end, so the next reader can go on from here.
    void save(std::uint64_t& bits, unsigned& count, unsigned& missing) const noexcept
    {
        packed_->skip(used_);
        bits = bits_;
        count = count_;
        missing = missing_;
    }

private:
    [[nodiscard]] bool has_bytes()
    {
        if (used_ == piece_.size()) {
            packed_->skip(used_);
            used_ = 0;
            piece_ = packed_->peek();
        }
        return !piece_.empty();
    }

    ByteStream* packed_;
    std::span<const std::uint8_t> piece_;
    std::size_t used_ = 0; // of this piece
    std::uint64_t bits_;
    unsigned count_;
    unsigned missing_; // of these bits
};

// What the codes of a block stand for, in the order of their lengths in the data.
struct Inflater::Meaning {
    std::array<Symbol, 288> codes{};
    std::array<Symbol, 32> distances{};

    explicit constexpr Meaning(Kind kind)
    {
        using enum Symbol::Kind;
        for (std::uint16_t i = 0; i < 256; ++i) {
            codes[i] = {byte, 0, 0, i};
        }
        codes[256] = {end};
        // Short copies have their own codes. For longer ones, a code stands for a range.
        for (std::uint16_t i = 0; i < 28; ++i) {
            const int more = i < 8 ? 0 : i / 4 - 1;
            const int first = i < 8 ? i : (4 + i % 4) << more;
            codes[257U + i] = {number, 0, static_cast<std::uint8_t>(more),
                               static_cast<std::uint16_t>(first + 3)};
        }
        const bool is_large = kind == Kind::deflate64;
        codes[285] = is_large ? Symbol{number, 0, 16, 3} : Symbol{number, 0, 0, 258};
        for (std::uint16_t i = 0; i < (is_large ? 32 : 30); ++i) {
            const int more = i < 4 ? 0 : i / 2 - 1;
            const int first = i < 4 ? i : (2 + i % 2) << more;
            distances[i] = {number, 0, static_cast<std::uint8_t>(more),
                            static_cast<std::uint16_t>(first + 1)};
        }
    }

    [[nodiscard]] static const Meaning& of(Kind kind) noexcept
    {
        static constexpr Meaning deflate(Kind::deflate);
        static constexpr Meaning deflate64(Kind::deflate64);
        return kind == Kind::deflate64 ? deflate64 : deflate;
    }
};

bool Inflater::Codes::set(std::span<const std::uint8_t> lengths,
                          std::span<const Symbol> meaning) noexcept
{
    std::array<std::uint16_t, longest + 1> count{};
    for (const std::uint8_t length : lengths) {
        ++count[length];
    }
    // Shorter codes come first. After the last code of one length, the next one has one more bit.
    // Here, all of them get 15 bits, with zeros at the end, so it's easy to compare them.
    std::uint32_t code = 0;
    std::uint16_t place = 0;
    for (unsigned length = 1; length <= longest; ++length) {
        const std::uint32_t step = 1U << (longest - length);
        place_[length] = place;
        first_[length] = code;
        code += count[length] * step;
        end_[length] = code;
        place = static_cast<std::uint16_t>(place + count[length]);
    }
    if (code > 1U << longest) {
        return false;
    }

    short_ones_.fill({});
    std::array<std::uint16_t, longest + 1> next = place_;
    for (std::size_t i = 0; i < lengths.size(); ++i) {
        const std::uint8_t length = lengths[i];
        if (length == 0) {
            continue; // this block has no code for it
        }
        Symbol symbol = meaning[i];
        symbol.code_length = length;
        const std::uint32_t number = next[length] - place_[length];
        symbols_[next[length]] = symbol;
        ++next[length];
        if (length <= longest_short_one) {
            // Whatever comes after the code doesn't matter.
            const std::uint32_t own = first_[length] + (number << (longest - length));
            for (std::size_t bits = reverse_15_bits(own); bits < short_ones_.size();
                 bits += std::size_t{1} << length) {
                short_ones_[bits] = symbol;
            }
        }
    }
    return true;
}

Inflater::Symbol Inflater::Codes::find_long_one(std::uint64_t bits) const noexcept
{
    const std::uint32_t code = reverse_15_bits(bits);
    for (unsigned length = longest_short_one + 1; length <= longest; ++length) {
        if (code < end_[length]) {
            return symbols_[place_[length] + ((code - first_[length]) >> (longest - length))];
        }
    }
    return {};
}

std::size_t Inflater::unpack(ByteStream& packed, std::span<std::uint8_t> buffer, std::size_t start)
{
    BitReader bits(packed, bits_, bit_count_, missing_bits_);
    const std::uint64_t most_blocks = blocks_ + most_blocks_at_once;
    std::size_t place = start;
    while (state_ == State::going_on && place < buffer.size() &&
           (block_ != Block::none || blocks_ < most_blocks)) {
        switch (block_) {
        case Block::none:
            start_block(bits);
            break;
        case Block::stored:
            place = copy_stored(bits, buffer, place);
            break;
        case Block::coded:
            place = follow_codes(bits, buffer, place);
            break;
        }
    }
    bits.save(bits_, bit_count_, missing_bits_);
    return place;
}

void Inflater::start_block(BitReader& bits)
{
    ++blocks_;
    bool makes_sense = bits.fill();
    is_last_block_ = bits.take(1) == 1;
    switch (bits.take(2)) {
    case 0: { // this one isn't packed
        bits.skip_to_next_byte();
        left_ = bits.take(16);
        makes_sense = makes_sense && (left_ ^ bits.take(16)) == 0xFFFF; // the length comes twice
        block_ = Block::stored;
        break;
    }
    case 1: { // the usual codes. The data doesn't have to list them
        struct Usual {
            Codes codes;
            Codes distances;
            explicit Usual(Kind kind)
            {
                std::array<std::uint8_t, 288> lengths{};
                std::fill(lengths.begin(), lengths.begin() + 144, std::uint8_t{8});
                std::fill(lengths.begin() + 144, lengths.begin() + 256, std::uint8_t{9});
                std::fill(lengths.begin() + 256, lengths.begin() + 280, std::uint8_t{7});
                std::fill(lengths.begin() + 280, lengths.end(), std::uint8_t{8});
                const Meaning& meaning = Meaning::of(kind);
                static_cast<void>(codes.set(lengths, meaning.codes));
                lengths.fill(5);
                static_cast<void>(distances.set(std::span(lengths).first(32), meaning.distances));
            }
        };
        static const Usual deflate(Kind::deflate);
        static const Usual deflate64(Kind::deflate64);
        const Usual& usual = kind_ == Kind::deflate64 ? deflate64 : deflate;
        codes_ = usual.codes;
        distances_ = usual.distances;
        block_ = Block::coded;
        break;
    }
    case 2:
        makes_sense = makes_sense && read_codes(bits);
        block_ = Block::coded;
        break;
    default:
        makes_sense = false;
        break;
    }
    if (!makes_sense || bits.is_cut_off()) {
        state_ = State::damaged;
    } else if (block_ == Block::stored && left_ == 0) {
        end_block();
    }
}

void Inflater::end_block() noexcept
{
    block_ = Block::none;
    if (is_last_block_) {
        state_ = State::finished;
    }
}

// Reads the lengths of all codes. This list is packed too, with codes of its own.
bool Inflater::read_codes(BitReader& bits)
{
    const std::size_t code_count = 257 + bits.take(5);
    const std::size_t distance_count = 1 + bits.take(5);
    const std::size_t count_of_lengths = 4 + bits.take(4);

    // The ones that are often missing come last, so the data can leave them out.
    constexpr std::array<std::uint8_t, 19> order{16, 17, 18, 0, 8,  7, 9,  6, 10, 5,
                                                 11, 4,  12, 3, 13, 2, 14, 1, 15};
    std::array<std::uint8_t, 19> small_lengths{};
    for (std::size_t i = 0; i < count_of_lengths; ++i) {
        if (!bits.fill()) {
            return false;
        }
        small_lengths[order[i]] = static_cast<std::uint8_t>(bits.take(3));
    }
    static constexpr auto numbers = [] {
        std::array<Symbol, 19> all{};
        for (std::uint16_t i = 0; i < all.size(); ++i) {
            all[i] = {Symbol::Kind::number, 0, 0, i};
        }
        return all;
    }();
    Codes& codes_of_lengths = distances_; // it gets its own codes at the end
    if (!codes_of_lengths.set(small_lengths, numbers)) {
        return false;
    }

    std::array<std::uint8_t, 288 + 32> lengths{};
    const std::size_t total = code_count + distance_count;
    for (std::size_t i = 0; i < total;) {
        if (!bits.fill()) {
            return false;
        }
        const Symbol symbol = codes_of_lengths.find(bits.peek());
        if (symbol.kind == Symbol::Kind::nothing) {
            return false;
        }
        bits.skip(symbol.code_length);
        std::uint8_t length = 0;
        std::size_t times = 1;
        switch (symbol.value) {
        case 16: // the last one again
            if (i == 0) {
                return false;
            }
            length = lengths[i - 1];
            times = 3 + bits.take(2);
            break;
        case 17: // there are no codes for some symbols
            times = 3 + bits.take(3);
            break;
        case 18:
            times = 11 + bits.take(7);
            break;
        default:
            length = static_cast<std::uint8_t>(symbol.value);
            break;
        }
        for (; times > 0 && i < total; --times) {
            lengths[i] = length;
            ++i;
        }
    }
    const Meaning& meaning = Meaning::of(kind_);
    const std::span<const std::uint8_t> all(lengths);
    return codes_.set(all.first(code_count), meaning.codes) &&
           distances_.set(all.subspan(code_count, distance_count), meaning.distances);
}

std::size_t Inflater::copy_stored(BitReader& bits, std::span<std::uint8_t> buffer,
                                  std::size_t place)
{
    const std::size_t room = std::min(left_, buffer.size() - place);
    const std::size_t count = bits.take_bytes(buffer.subspan(place, room));
    left_ -= count;
    if (count < room) {
        state_ = State::damaged;
    } else if (left_ == 0) {
        end_block();
    }
    return place + count;
}

// Nearly all of the time goes into this function. It works with a copy of the reader, because
// only that one can stay in the registers of the processor. That's much faster.
std::size_t Inflater::follow_codes(BitReader& reader, std::span<std::uint8_t> buffer,
                                   std::size_t place)
{
    using enum Symbol::Kind;
    BitReader bits = reader;
    const auto fill = [&reader, &bits] {
        if (bits.fill_quickly()) {
            return true;
        }
        reader = bits;
        const bool is_fine = reader.fill_byte_by_byte();
        bits = reader;
        return is_fine;
    };
    if (left_ > 0) { // the rest of a copy that didn't fit in the last buffer
        const std::size_t count = std::min(left_, buffer.size() - place);
        copy_back(buffer, place, distance_, count);
        place += count;
        left_ -= count;
    }
    state_ = State::damaged; // unless it gets to a place where everything is fine
    while (true) {
        if (place == buffer.size()) {
            state_ = State::going_on;
            break;
        }
        if (!fill()) {
            break;
        }
        // Every code has up to 15 bits. So there are always enough for a second one, and for the
        // bits that come after it.
        Symbol symbol = codes_.find(bits.peek());
        bits.skip(symbol.code_length);
        if (symbol.kind == byte && !bits.is_cut_off()) {
            buffer[place] = static_cast<std::uint8_t>(symbol.value);
            ++place;
            if (place == buffer.size()) {
                continue;
            }
            symbol = codes_.find(bits.peek());
            bits.skip(symbol.code_length);
            if (symbol.kind == byte && !bits.is_cut_off()) {
                buffer[place] = static_cast<std::uint8_t>(symbol.value);
                ++place;
                continue;
            }
        }
        if (symbol.kind == nothing || bits.is_cut_off()) {
            break;
        }
        if (symbol.kind == end) {
            state_ = State::going_on;
            end_block();
            break;
        }
        const std::size_t length = symbol.value + std::size_t{bits.take(symbol.more_bits)};
        if (!fill()) {
            break;
        }
        const Symbol from = distances_.find(bits.peek());
        bits.skip(from.code_length);
        const std::size_t distance = from.value + std::size_t{bits.take(from.more_bits)};
        if (from.kind == nothing || distance > place || bits.is_cut_off()) {
            break; // there is nothing so far back
        }
        const std::size_t count = std::min(length, buffer.size() - place);
        copy_back(buffer, place, distance, count);
        place += count;
        if (count < length) {
            left_ = length - count;
            distance_ = distance;
        }
    }
    reader = bits;
    return place;
}

} // namespace ice
