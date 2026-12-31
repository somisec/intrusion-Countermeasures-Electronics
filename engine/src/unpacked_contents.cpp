// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/unpacked_contents.h"

#include <algorithm>
#include <iterator>
#include <utility>

namespace ice {
namespace {

// A new block takes about as much time as this many bytes.
constexpr std::uint64_t bytes_per_block = 1024;

} // namespace

StoredContents::StoredContents(Contents& archive, std::uint64_t start, std::uint64_t size,
                               UnpackingWork& work)
    : archive_(archive), start_(start), size_(std::min(size, archive.size() - start)),
      is_damaged_(size_ < size), work_(work)
{
}

std::size_t StoredContents::read(std::uint64_t place, std::span<std::uint8_t> into)
{
    if (place >= size_) {
        return 0;
    }
    const auto count =
        static_cast<std::size_t>(std::min<std::uint64_t>(into.size(), size_ - place));
    work_.add(count);
    return archive_.read(start_ + place, into.first(count));
}

SmallContents::SmallContents(std::vector<std::uint8_t> bytes, bool is_damaged,
                             std::uint64_t end_in_archive, UnpackingWork& work)
    : bytes_(std::move(bytes)), is_damaged_(is_damaged), end_(end_in_archive)
{
    work.add(bytes_.size());
}

std::size_t SmallContents::read(std::uint64_t place, std::span<std::uint8_t> into)
{
    MemoryContents contents(bytes_);
    return contents.read(place, into);
}

UnpackedContents::UnpackedContents(Contents& archive, std::uint64_t start, Inflater::Kind kind,
                                   std::uint64_t size, UnpackingWork& work,
                                   const Settings& settings)
    : settings_(settings), start_(start), kind_(kind),
      // The data says itself where it ends. What the archive says about that doesn't matter.
      packed_(archive, start, archive.size()), inflater_(kind), work_(work), size_(size),
      end_(start),
      // Most files are small. With one more byte, there is room to notice the end.
      buffer_(static_cast<std::size_t>(std::min<std::uint64_t>(size, settings.new_bytes - 1)) + 1),
      distance_(settings.new_bytes)
{
}

std::size_t UnpackedContents::read(std::uint64_t place, std::span<std::uint8_t> into)
{
    std::size_t done = 0;
    while (done < into.size()) {
        const std::uint64_t next = place + done;
        if (is_size_known_ && next >= size_) {
            break;
        }
        go_near(next);
        if (next < buffer_end()) {
            const auto skip = static_cast<std::size_t>(next - buffer_start_);
            const std::size_t count = std::min(into.size() - done, used_ - skip);
            std::copy_n(buffer_.begin() + static_cast<std::ptrdiff_t>(skip), count,
                        into.begin() + static_cast<std::ptrdiff_t>(done));
            done += count;
        } else {
            unpack_more();
        }
    }
    return done;
}

// Goes back to a bookmark if this place isn't in the buffer anymore, or on to one if that saves
// work.
void UnpackedContents::go_near(std::uint64_t place)
{
    if (place >= buffer_start_ && place <= buffer_end()) {
        return;
    }
    const auto after = std::ranges::upper_bound(bookmarks_, place, {}, &Bookmark::place);
    const bool has_bookmark = after != bookmarks_.begin();
    if (place > buffer_end() && (!has_bookmark || std::prev(after)->place <= buffer_end())) {
        return; // the shortest way is to go on from here
    }
    if (has_bookmark) {
        const Bookmark& bookmark = *std::prev(after);
        packed_.go_to(bookmark.place_in_archive);
        inflater_ = bookmark.inflater;
        std::ranges::copy(bookmark.before, buffer_.begin());
        used_ = bookmark.before.size();
        buffer_start_ = bookmark.place - used_;
    } else {
        packed_.go_to(start_);
        inflater_ = Inflater(kind_);
        used_ = 0;
        buffer_start_ = 0;
    }
}

void UnpackedContents::unpack_more()
{
    if (used_ == buffer_.size()) {
        make_room();
    }
    const std::uint64_t blocks = inflater_.blocks();
    const std::size_t end = inflater_.unpack(packed_, buffer_, used_);
    const std::size_t count = end - used_;
    used_ = end;
    if (inflater_.state() != Inflater::State::going_on) {
        size_ = buffer_end();
        is_size_known_ = true;
        end_ = packed_.place() - inflater_.unused_bytes();
        is_damaged_ = inflater_.state() == Inflater::State::damaged;
    }
    work_.add(count + (inflater_.blocks() - blocks) * bytes_per_block);
}

void UnpackedContents::make_room()
{
    const std::size_t full_size = Inflater::window + settings_.new_bytes;
    if (buffer_.size() < full_size) {
        buffer_.resize(full_size); // the file is larger than the archive says, or large anyway
        return;
    }
    const auto keep = std::prev(buffer_.end(), Inflater::window);
    const std::uint64_t last = bookmarks_.empty() ? 0 : bookmarks_.back().place;
    if (buffer_end() >= last + distance_) {
        if (bookmarks_.size() == settings_.bookmarks) {
            // Every second one is enough.
            const std::size_t rest = bookmarks_.size() / 2;
            for (std::size_t i = 0; i < rest; ++i) {
                bookmarks_[i] = std::move(bookmarks_[2 * i + 1]);
            }
            bookmarks_.erase(bookmarks_.begin() + static_cast<std::ptrdiff_t>(rest),
                             bookmarks_.end());
            distance_ *= 2;
        }
        bookmarks_.push_back(
            {buffer_end(), packed_.place(), inflater_, std::vector(keep, buffer_.end())});
    }
    buffer_start_ += used_ - Inflater::window;
    std::copy(keep, buffer_.end(), buffer_.begin());
    used_ = Inflater::window;
}

} // namespace ice
