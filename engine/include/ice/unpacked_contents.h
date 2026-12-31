// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/contents.h"
#include "ice/inflate.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace ice {

// An archive makes more work than it should. Somebody can make a file of 42 KB that unpacks to
// more than any disk can hold.
class TooMuchToUnpack : public std::runtime_error {
public:
    TooMuchToUnpack() : std::runtime_error("there is too much to unpack") {}
};

// Counts the bytes that come out of an archive, and out of the archives in there.
class UnpackingWork {
public:
    explicit UnpackingWork(std::uint64_t most) noexcept : most_(most) {}

    // Throws TooMuchToUnpack if that's more than allowed.
    void add(std::uint64_t bytes)
    {
        done_ += bytes;
        if (done_ > most_) {
            throw TooMuchToUnpack();
        }
    }

    [[nodiscard]] std::uint64_t done() const noexcept { return done_; }

private:
    std::uint64_t most_;
    std::uint64_t done_ = 0;
};

// The contents of a file in an archive. Read them once from the start to the end. After that,
// everything here is right, and the parsers can jump around in them.
class ArchivedContents : public Contents {
public:
    // Whether the rest of the file is missing, or makes no sense.
    [[nodiscard]] virtual bool is_damaged() const noexcept = 0;

    // Where its data ends in the archive.
    [[nodiscard]] virtual std::uint64_t end_in_archive() const noexcept = 0;
};

// A file that isn't packed. So it's just a part of the archive.
class StoredContents final : public ArchivedContents {
public:
    // Everything has to stay in memory as long as this is in use. `start` has to be in the
    // archive, but the file can be too large for it.
    StoredContents(Contents& archive, std::uint64_t start, std::uint64_t size, UnpackingWork& work);

    [[nodiscard]] std::uint64_t size() const override { return size_; }
    [[nodiscard]] std::size_t read(std::uint64_t place, std::span<std::uint8_t> into) override;
    [[nodiscard]] bool is_damaged() const noexcept override { return is_damaged_; }
    [[nodiscard]] std::uint64_t end_in_archive() const noexcept override { return start_ + size_; }

private:
    Contents& archive_;
    std::uint64_t start_;
    std::uint64_t size_;
    bool is_damaged_;
    UnpackingWork& work_;
};

// A small file. All of it is in memory.
class SmallContents final : public ArchivedContents {
public:
    SmallContents(std::vector<std::uint8_t> bytes, bool is_damaged, std::uint64_t end_in_archive,
                  UnpackingWork& work);

    [[nodiscard]] std::uint64_t size() const override { return bytes_.size(); }
    [[nodiscard]] std::size_t read(std::uint64_t place, std::span<std::uint8_t> into) override;
    [[nodiscard]] bool is_damaged() const noexcept override { return is_damaged_; }
    [[nodiscard]] std::uint64_t end_in_archive() const noexcept override { return end_; }

private:
    std::vector<std::uint8_t> bytes_;
    bool is_damaged_;
    std::uint64_t end_;
};

// A packed file. This unpacks what somebody wants to read, and forgets it again, so it doesn't
// need much memory, no matter how large the file is.
//
// Normally, nobody can unpack the middle of a file without everything before it. So this puts
// bookmarks into the data, and goes on from the last one before a place.
class UnpackedContents final : public ArchivedContents {
public:
    // Only the tests need other numbers.
    struct Settings {
        // The buffer has room for so much, and for the last 64 KB before that.
        std::size_t new_bytes = 1024 * 1024;
        // All of them together need up to 5 MB. In a large file, they are further apart.
        std::size_t bookmarks = 64;
    };

    // `size` is what the archive says about the file. It doesn't have to be right.
    UnpackedContents(Contents& archive, std::uint64_t start, Inflater::Kind kind,
                     std::uint64_t size, UnpackingWork& work)
        : UnpackedContents(archive, start, kind, size, work, Settings())
    {
    }
    UnpackedContents(Contents& archive, std::uint64_t start, Inflater::Kind kind,
                     std::uint64_t size, UnpackingWork& work, const Settings& settings);

    [[nodiscard]] std::uint64_t size() const override { return size_; }
    [[nodiscard]] std::size_t read(std::uint64_t place, std::span<std::uint8_t> into) override;
    [[nodiscard]] bool is_damaged() const noexcept override { return is_damaged_; }
    [[nodiscard]] std::uint64_t end_in_archive() const noexcept override { return end_; }

private:
    struct Bookmark {
        std::uint64_t place = 0;
        std::uint64_t place_in_archive = 0;
        Inflater inflater;
        std::vector<std::uint8_t> before; // what the next copies can point to
    };

    [[nodiscard]] std::uint64_t buffer_end() const noexcept { return buffer_start_ + used_; }
    void go_near(std::uint64_t place);
    void unpack_more();
    void make_room();

    const Settings settings_;
    const std::uint64_t start_;
    const Inflater::Kind kind_;
    ByteStream packed_;
    Inflater inflater_;
    UnpackingWork& work_;
    std::uint64_t size_;
    bool is_size_known_ = false; // only after the first time that it came to the end
    bool is_damaged_ = false;
    std::uint64_t end_; // of the packed data

    std::vector<std::uint8_t> buffer_;
    std::size_t used_ = 0;           // of the buffer
    std::uint64_t buffer_start_ = 0; // the place in the file

    std::vector<Bookmark> bookmarks_; // from the start of the file to its end
    std::uint64_t distance_;          // between two of them, at least
};

} // namespace ice
