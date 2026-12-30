// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/contents.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ice {

// Reads small things that are close to each other. With this, not every one of them needs a call
// to Windows.
class ReadAhead final : public Contents {
public:
    // The contents have to stay in memory as long as this is in use.
    explicit ReadAhead(Contents& contents) : contents_(contents) {}

    [[nodiscard]] std::uint64_t size() const override { return contents_.size(); }
    [[nodiscard]] std::size_t read(std::uint64_t place, std::span<std::uint8_t> into) override;

    // What it has in memory from this place on. That's at least `count` bytes, unless the contents
    // end before that. It can't be more than 64 KB. They stay there until the next call.
    [[nodiscard]] std::span<const std::uint8_t> peek(std::uint64_t place, std::size_t count);

private:
    Contents& contents_;
    std::vector<std::uint8_t> buffer_;
    std::uint64_t start_ = 0;
};

// Whether a file has the name of a ZIP file.
[[nodiscard]] bool is_called_zip(std::string_view name) noexcept;

// What a ZIP file says about one of the files in it. Nothing of that has to be true.
struct ZipEntry {
    // These are all methods that Explorer can unpack. From 1 to 6, they are from before 1993.
    static constexpr std::uint16_t stored = 0;
    static constexpr std::uint16_t shrink = 1;
    static constexpr std::uint16_t reduce_1 = 2; // and up to 5, with other numbers
    static constexpr std::uint16_t implode = 6;
    static constexpr std::uint16_t deflate = 8;
    static constexpr std::uint16_t deflate64 = 9;
    [[nodiscard]] static constexpr bool is_old(std::uint16_t method) noexcept
    {
        return method >= shrink && method <= implode;
    }

    std::string name; // in UTF-8. Folders end with a /

    // An archive can have several names for the same file, and some programs show one of these.
    std::vector<std::string> other_names;

    std::uint16_t method = stored;
    std::uint16_t flags = 0; // two of them are for the method "implode"
    bool needs_password = false;
    std::uint64_t packed_size = 0;
    std::uint64_t size = 0;

    // Where its contents start in the archive. Nothing if there is no file at that place.
    std::optional<std::uint64_t> start;

    // Whether the file is on the list. If not, most programs never show it to anybody.
    bool is_listed = true;

    // Whether the own header of the file says the same about its size.
    bool is_size_confirmed = false;
};

// Finds the files in a ZIP file.
//
// There is a list of them at its end, and each file also has a header of its own. Programs don't
// agree on what to do if the two are different, or if there are two lists. Attackers use that, so
// that the scanner sees something else than the user. That's why this finds everything that any
// program could unpack:
//
// - All files on the last list. That's what Explorer shows.
// - A file once more, if its own header says that it's packed in another way.
// - Files that aren't on this list, for example because somebody has put two ZIP files together.
class ZipReader {
public:
    // More would need too much memory.
    static constexpr std::size_t most_files = 1'000'000;

    // Gives nothing if this isn't a ZIP file. There can be something else at its start, such as a
    // program that unpacks it. The contents have to stay in memory as long as the reader.
    //
    // `name` is the name of the file. If it says that this is a ZIP file, somebody will try to open
    // it as one. So this also searches in a file that doesn't look like one at all.
    [[nodiscard]] static std::unique_ptr<ZipReader> open(Contents& contents, std::string_view name);

    // The next file, or nothing at the end. They come in the order of their contents, and that
    // isn't always the order on the list.
    [[nodiscard]] std::optional<ZipEntry> next();

    // Call this when somebody has looked at everything up to this place. next() also searches for
    // files, but only where nobody has looked.
    void seen_until(std::uint64_t place) noexcept;

    // All of the ZIP file. It's faster to read small files with this one.
    [[nodiscard]] Contents& contents() noexcept { return contents_; }

    // Whether the list is missing, or makes no sense from some place on.
    [[nodiscard]] bool is_list_damaged() const noexcept { return is_list_damaged_; }

    // Whether there are more than most_files on the list. The rest is left out.
    [[nodiscard]] bool has_too_many_files() const noexcept { return has_too_many_files_; }

private:
    // A file on the list.
    struct Record {
        std::uint64_t header = 0; // the place of its own header
        std::uint64_t place = 0;  // of the record itself
    };
    // What a file says about itself.
    struct Header {
        ZipEntry entry;
        bool has_size = false;
    };

    explicit ZipReader(Contents& contents) : contents_(contents), list_(contents) {}

    [[nodiscard]] bool find_list();
    [[nodiscard]] bool read_list(std::uint64_t start, std::uint64_t end, std::uint64_t offset);
    [[nodiscard]] ZipEntry read(const Record& record);
    [[nodiscard]] std::optional<Header> read_header(std::uint64_t place);
    [[nodiscard]] std::optional<ZipEntry> search();

    ReadAhead contents_;
    ReadAhead list_; // it's far away from the files, so it has its own buffer
    std::vector<Record> records_;
    std::size_t next_record_ = 0;
    std::optional<ZipEntry> next_entry_; // if it already knows what comes next
    bool is_list_damaged_ = false;
    bool has_too_many_files_ = false;

    std::uint64_t seen_until_ = 0;
    std::uint64_t search_from_ = 0; // there can be more files between these two places
    std::uint64_t search_to_ = 0;
};

} // namespace ice
