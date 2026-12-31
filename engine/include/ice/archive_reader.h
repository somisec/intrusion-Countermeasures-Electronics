// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/archive_limits.h"
#include "ice/contents.h"
#include "ice/scan_messages.h"
#include "ice/unpacked_contents.h"
#include "ice/zip_reader.h"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ice {

// A file in an archive.
struct ArchivedFile {
    // In UTF-8. If "setup.exe" is in an archive in this one, that's "inner.zip > setup.exe".
    std::string name;
    std::vector<std::string> other_names; // see ZipEntry
    std::uint64_t size = 0; // that's what the archive says. Only the contents know it for sure
    bool is_listed = true;  // see ZipEntry

    // Nothing if nobody can unpack it, and then `state` says why.
    std::unique_ptr<ArchivedContents> contents;
    FileInside::State state = FileInside::State::complete;
};

// Goes through all files in an archive, and through the archives in there.
class ArchiveReader {
public:
    // Gives nothing if this isn't an archive. The contents have to stay in memory as long as the
    // reader. All functions throw TooMuchToUnpack at one of the limits, and the contents do so too.
    [[nodiscard]] static std::unique_ptr<ArchiveReader>
    open(Contents& contents, std::string_view name, const ArchiveLimits& limits = {});

    // Goes to the next file, and forgets the last one. Gives nullptr at the end.
    [[nodiscard]] const ArchivedFile* next();

    // Call this after reading the current file. If it's an archive, this gives true, and the next
    // files come from in there. After that, it goes on in this one.
    bool enter();

    // How much has come out of the archive so far, in bytes.
    [[nodiscard]] std::uint64_t work() const noexcept { return work_.done(); }

    // Whether there are archives in it that it didn't look into, because they are too deep.
    [[nodiscard]] bool is_too_deep() const noexcept { return is_too_deep_; }

    // Whether there is a file in it that's too large for the old method that it's packed with.
    [[nodiscard]] bool has_large_old_file() const noexcept { return has_large_old_file_; }

    // See ZipReader. This is for all archives together.
    [[nodiscard]] bool is_list_damaged() const noexcept { return is_list_damaged_; }
    [[nodiscard]] bool has_too_many_files() const noexcept { return has_too_many_files_; }

private:
    struct Level {
        std::string name;                   // for example "inner.zip > "
        std::unique_ptr<Contents> contents; // empty for the first one, because it isn't ours
        std::unique_ptr<ZipReader> files;
    };

    ArchiveReader(const ArchiveLimits& limits, std::uint64_t size)
        : limits_(limits), work_(limits.most_bytes(size))
    {
    }

    void leave_file();
    [[nodiscard]] ArchivedFile to_file(const Level& level, ZipEntry entry);
    [[nodiscard]] std::unique_ptr<ArchivedContents> contents_of(const Level& level,
                                                                const ZipEntry& entry);
    [[nodiscard]] std::unique_ptr<ArchivedContents> unpack_old_file(Contents& archive,
                                                                    const ZipEntry& entry);
    [[nodiscard]] static bool is_encrypted(const ZipEntry& entry, ArchivedContents& contents);

    ArchiveLimits limits_;
    UnpackingWork work_;
    std::vector<Level> levels_;
    ArchivedFile file_;          // the current one
    bool can_skip_file_ = false; // whether its place in the archive is clear
    bool is_too_deep_ = false;
    bool has_large_old_file_ = false;
    bool is_list_damaged_ = false;
    bool has_too_many_files_ = false;
};

} // namespace ice
