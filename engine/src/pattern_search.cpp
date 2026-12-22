// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/pattern_search.h"

#include <algorithm>
#include <limits>
#include <map>
#include <stdexcept>
#include <utility>

namespace ice {
namespace {

// Long enough to be rare, and short enough to keep the map small.
constexpr std::size_t longest_anchor = 4;

constexpr std::size_t nothing = std::numeric_limits<std::size_t>::max();

bool is_letter(std::uint8_t byte)
{
    return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z');
}

bool is_letter_or_digit(std::uint8_t byte)
{
    return is_letter(byte) || (byte >= '0' && byte <= '9');
}

// The map doesn't see the difference between capitals and small letters. The
// comparison of the whole pattern sorts that out later.
std::uint8_t to_small(std::uint8_t byte)
{
    return byte >= 'A' && byte <= 'Z' ? static_cast<std::uint8_t>(byte + 32) : byte;
}

// Whether the map can use this byte: it has to be clear which byte it is.
bool is_known(const PatternByte& byte)
{
    return byte.mask == 0xFF || (byte.mask == 0xDF && is_letter(byte.value));
}

// The rarer a byte is in normal files, the fewer false starts there are.
int rareness(std::uint8_t byte)
{
    if (byte == 0x00 || byte == 0xFF || byte == ' ') {
        return 1;
    }
    return is_letter_or_digit(byte) ? 4 : 6;
}

struct Piece {
    std::size_t start = 0;
    std::size_t length = 0;
};

// Picks the piece that will cause the fewest false starts.
Piece choose_anchor(const std::vector<PatternByte>& bytes)
{
    Piece best;
    int best_score = 0;
    for (std::size_t start = 0; start < bytes.size(); ++start) {
        int score = 0;
        for (std::size_t length = 1; length <= longest_anchor; ++length) {
            const std::size_t last = start + length - 1;
            if (last >= bytes.size() || !is_known(bytes[last])) {
                break;
            }
            // The same byte twice in a row says less than two different ones.
            const bool repeated = length > 1 && bytes[last].value == bytes[last - 1].value;
            score += repeated ? 1 : rareness(bytes[last].value);
            if (score > best_score) {
                best_score = score;
                best = {start, length};
            }
        }
    }
    return best;
}

} // namespace

PatternSearch::PatternSearch(std::vector<Pattern> patterns) : patterns_(std::move(patterns))
{
    // First the anchors. Patterns with the same anchor share a place on the map.
    std::map<std::vector<std::uint8_t>, std::vector<Anchor>> anchors;
    for (std::size_t i = 0; i < patterns_.size(); ++i) {
        const std::vector<PatternByte>& bytes = patterns_[i].bytes;
        const Piece piece = choose_anchor(bytes);
        if (piece.length == 0) {
            throw std::invalid_argument("a pattern needs at least one complete byte");
        }
        std::vector<std::uint8_t> text;
        for (std::size_t k = 0; k < piece.length; ++k) {
            text.push_back(to_small(bytes[piece.start + k].value));
        }
        const std::size_t end = piece.start + piece.length;
        anchors[text].push_back({i, end});

        // Two more bytes on both sides, to see where a whole word ends.
        look_back_ = std::max(look_back_, end + 2);
        look_ahead_ = std::max(look_ahead_, bytes.size() - end + 2);
    }

    // Give every byte that is in an anchor its own column. Column 0 is for all
    // the others.
    for (const auto& [text, owners] : anchors) {
        for (const std::uint8_t byte : text) {
            if (column_[byte] == 0) {
                column_[byte] = static_cast<std::uint8_t>(columns_++);
            }
        }
    }
    for (std::uint8_t letter = 'A'; letter <= 'Z'; ++letter) {
        column_[letter] = column_[to_small(letter)];
    }

    // Now the map, first as a tree: every anchor is a path that starts in row 0.
    std::vector<std::size_t> tree(columns_, nothing);
    std::vector<const std::vector<Anchor>*> owners_of(1, nullptr);
    for (const auto& [text, owners] : anchors) {
        std::size_t row = 0;
        for (const std::uint8_t byte : text) {
            const std::size_t place = row * columns_ + column_[byte];
            if (tree[place] == nothing) {
                tree[place] = owners_of.size();
                owners_of.push_back(nullptr);
                tree.resize(tree.size() + columns_, nothing);
            }
            row = tree[place];
        }
        owners_of[row] = &owners;
    }

    // Then every dead end gets a way out. After "abc", the map may have to go on
    // as if it had only seen "bc". That is the row for the longest ending that is
    // also the start of an anchor. Rows close to row 0 come first, because the
    // others need them.
    const std::size_t rows = owners_of.size();
    std::vector<std::size_t> ending(rows, 0);
    std::vector<std::size_t> shorter_hit(rows, nothing);
    std::vector<std::size_t> order{0};
    for (std::size_t i = 0; i < order.size(); ++i) {
        const std::size_t row = order[i];
        for (std::size_t column = 0; column < columns_; ++column) {
            const std::size_t way_out = row == 0 ? 0 : tree[ending[row] * columns_ + column];
            std::size_t& next = tree[row * columns_ + column];
            if (next == nothing) {
                next = way_out;
                continue;
            }
            ending[next] = way_out;
            shorter_hit[next] = owners_of[way_out] != nullptr ? way_out : shorter_hit[way_out];
            order.push_back(next);
        }
    }

    // Last, put the rows with a hit at the end.
    const auto is_hit = [&](std::size_t row) {
        return owners_of[row] != nullptr || shorter_hit[row] != nothing;
    };
    std::ranges::stable_partition(order, [&](std::size_t row) { return !is_hit(row); });
    if (rows > std::numeric_limits<std::uint32_t>::max() / columns_) {
        throw std::length_error("too many patterns");
    }
    std::vector<std::size_t> new_row(rows);
    for (std::size_t i = 0; i < rows; ++i) {
        new_row[order[i]] = i;
    }
    const auto first = std::ranges::find_if(order, is_hit);
    const auto rows_without_hit = static_cast<std::size_t>(first - order.begin());

    map_.reserve(rows * columns_);
    for (const std::size_t row : order) {
        for (std::size_t column = 0; column < columns_; ++column) {
            // The map says where the next row starts, which saves a calculation.
            const std::size_t next = new_row[tree[row * columns_ + column]] * columns_;
            map_.push_back(static_cast<std::uint32_t>(next));
        }
        if (is_hit(row)) {
            Hit hit{anchors_.size(), 0, nothing};
            if (owners_of[row] != nullptr) {
                hit.count = owners_of[row]->size();
                anchors_.insert(anchors_.end(), owners_of[row]->begin(), owners_of[row]->end());
            }
            if (shorter_hit[row] != nothing) {
                hit.shorter = new_row[shorter_hit[row]] - rows_without_hit;
            }
            hits_.push_back(hit);
        }
    }
    first_hit_ = static_cast<std::uint32_t>(rows_without_hit * columns_);

    // Two bytes can start an anchor if the map leaves row 0 for the first one, and
    // then gets further than it would with the second one alone. An anchor of one
    // byte is complete already.
    can_start_.resize(256 * 256);
    for (std::size_t first_byte = 0; first_byte < 256; ++first_byte) {
        const std::uint32_t row = map_[column_[first_byte]];
        for (std::size_t second = 0; row != 0 && second < 256; ++second) {
            const bool further = map_[row + column_[second]] != map_[column_[second]];
            can_start_[second * 256 + first_byte] = row >= first_hit_ || further;
        }
    }
}

void PatternScan::start()
{
    window_.clear();
    window_start_ = 0;
    next_ = 0;
    row_ = 0;
}

void PatternScan::add(std::span<const std::uint8_t> piece, const OnMatch& on_match)
{
    window_.insert(window_.end(), piece.begin(), piece.end());

    // Stop a little before the end: the rest of a pattern may be in the next piece.
    if (window_.size() > next_ + search_->look_ahead_) {
        search_until(window_.size() - search_->look_ahead_, on_match);
    }
    // Forget what is too far back to be part of another match.
    if (next_ > search_->look_back_) {
        const std::size_t old = next_ - search_->look_back_;
        window_.erase(window_.begin(), window_.begin() + static_cast<std::ptrdiff_t>(old));
        window_start_ += old;
        next_ -= old;
    }
}

void PatternScan::finish(const OnMatch& on_match)
{
    search_until(window_.size(), on_match);
}

void PatternScan::search_until(std::size_t end, const OnMatch& on_match)
{
    // Local copies, because the compiler can keep those in the processor. This
    // loop runs for every byte of every file.
    const std::uint8_t* const data = window_.data();
    const std::uint32_t* const map = search_->map_.data();
    const std::uint8_t* const column = search_->column_.data();
    const std::uint8_t* const can_start = search_->can_start_.data();
    const std::uint32_t first_hit = search_->first_hit_;
    std::uint32_t row = row_;

    for (std::size_t i = next_; i < end; ++i) {
        if (row == 0) {
            while (i + 1 < end && can_start[data[i + 1] * 256U + data[i]] == 0) {
                ++i;
            }
        }
        row = map[row + column[data[i]]];
        if (row >= first_hit) {
            check(row, i + 1, on_match);
        }
    }
    row_ = row;
    next_ = end;
}

// At least one anchor ends right before `end`. Compare the complete patterns.
void PatternScan::check(std::uint32_t row, std::size_t end, const OnMatch& on_match) const
{
    std::size_t number = (row - search_->first_hit_) / search_->columns_;
    while (number != nothing) {
        const PatternSearch::Hit& hit = search_->hits_[number];
        for (const PatternSearch::Anchor& anchor :
             std::span(search_->anchors_).subspan(hit.first, hit.count)) {
            const Pattern& pattern = search_->patterns_[anchor.pattern];
            if (end < anchor.end || end - anchor.end + pattern.bytes.size() > window_.size()) {
                continue; // it would start before the file, or end after it
            }
            const std::size_t start = end - anchor.end;
            const bool fits = std::equal(
                pattern.bytes.begin(), pattern.bytes.end(),
                window_.begin() + static_cast<std::ptrdiff_t>(start),
                [](const PatternByte& expected, std::uint8_t byte) { return expected.fits(byte); });
            if (fits && (!pattern.whole_word || is_whole_word(pattern, start))) {
                on_match(anchor.pattern, window_start_ + start);
            }
        }
        number = hit.shorter;
    }
}

bool PatternScan::is_whole_word(const Pattern& pattern, std::size_t start) const
{
    const std::size_t end = start + pattern.bytes.size();
    if (!pattern.wide) {
        return (start < 1 || !is_letter_or_digit(window_[start - 1])) &&
               (end >= window_.size() || !is_letter_or_digit(window_[end]));
    }
    // A wide letter is the letter itself and then a zero.
    return (start < 2 || window_[start - 1] != 0 || !is_letter_or_digit(window_[start - 2])) &&
           (end + 1 >= window_.size() || window_[end + 1] != 0 ||
            !is_letter_or_digit(window_[end]));
}

} // namespace ice
