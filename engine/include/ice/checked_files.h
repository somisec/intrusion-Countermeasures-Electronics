// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/file_type.h"
#include "ice/hash_list.h"
#include "ice/sha256.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iosfwd>
#include <mutex>
#include <set>
#include <span>
#include <vector>

namespace ice {

// Stands for a file in one exact state. As soon as somebody changes the file, it gets
// another mark. platform/src/file_state.h explains where it comes from.
using FileMark = std::array<std::uint8_t, 12>;

// Remembers which files were clean, so the next scan doesn't have to read them again.
//
// It knows no names. Every file only needs 28 bytes: its mark, the start of its hash and four
// more details. With the hash, ICE notices when a file that was clean yesterday is on a new
// list of malware today. The type is there because the same file can have a second name, and
// a program that is clean as "setup.exe" isn't clean as "photo.jpg".
//
// This works as long as the rules stay the same. With new rules, it starts from nothing. With
// another list of malware, it only forgets the archives, because it doesn't have the hashes of the
// files in there.
class CheckedFiles {
public:
    struct File {
        FileMark mark{};
        HashStart hash{};
        FileType type = FileType::unknown;
        bool rules_left_out = false; // see is_virtual_disk()
        bool is_archive = false;
        bool has_gaps = false; // ICE couldn't look into everything in the archive
    };
    static_assert(sizeof(File) == 28);

    // Everybody who can change ICE's files on the disk can also change this memory. So ICE
    // forgets everything after 30 days and reads all files again. The unit is that of
    // Windows, steps of 100 nanoseconds.
    static constexpr std::uint64_t longest_time = 30ULL * 24 * 60 * 60 * 10'000'000;

    // More than that would need too much memory. Files that don't fit in are read every time.
    static constexpr std::size_t most_files = 3'000'000;

    // Knows nothing yet. `now` is the time in Windows' units.
    explicit CheckedFiles(std::uint64_t now) : started_(now) {}

    CheckedFiles(CheckedFiles&& other) noexcept;
    CheckedFiles& operator=(CheckedFiles&&) = delete;

    // What earlier scans have written down about a file in this state. Gives nullptr if
    // they don't know it. Files from add() aren't in here yet.
    [[nodiscard]] const File* find(const FileMark& mark) const;

    // Whether find() can give anything at all. If not, nobody has to ask for the marks.
    [[nodiscard]] bool can_find_files() const noexcept { return use_known_ && !known_.empty(); }

    // From now on, find() gives nothing, so every file is read again. The next scan still
    // gets to know all files, old and new.
    void check_everything_again() noexcept { use_known_ = false; }

    // Several threads can call these two at the same time.
    void add(const File& file);
    // For a file that isn't clean after all. This one counts more than add(), because the
    // same file can have two names, and the name can make a difference.
    void forget(const FileMark& mark);

    [[nodiscard]] std::size_t size() const;
    [[nodiscard]] bool has_new_files() const;

    // Whether anything is different from what the last scan has written down.
    [[nodiscard]] bool has_changed() const;

    // What the files were checked with.
    struct CheckedWith {
        Sha256Digest rules{}; // this one also stands for the version of ICE
        Sha256Digest lists{}; // of malware
    };

    // Gives everything to `put`, piece by piece, so it can be written down for the next scan.
    using Put = std::function<void(std::span<const std::uint8_t>)>;
    void write(const Put& put, const CheckedWith& with);

    // Reads that again. The result knows nothing if the rules are different or the time is
    // up. Throws DamagedData if the data makes no sense.
    [[nodiscard]] static CheckedFiles read(std::istream& input, const CheckedWith& with,
                                           std::uint64_t now);

private:
    std::uint64_t started_ = 0;
    std::vector<File> known_; // sorted by their marks
    bool use_known_ = true;

    mutable std::mutex mutex_; // for everything below
    // Blocks of the same size, because one large vector would need twice the memory for a
    // moment whenever it grows.
    std::vector<std::vector<File>> new_;
    std::size_t new_count_ = 0;
    std::set<FileMark> not_clean_;
};

} // namespace ice
