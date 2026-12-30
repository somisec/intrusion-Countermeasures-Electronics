// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/archive_reader.h"

#include "ice/old_methods.h"

#include <algorithm>
#include <utility>

namespace ice {
namespace {

// A packed file can't be more than this many times larger.
constexpr std::uint64_t best_packing = 1032;

// Windows can't unpack a file with a longer name, but an archive can have names of 64 KB. ICE only
// keeps the end of those. That's where a name says what a file is.
std::string shorten(const std::string& name)
{
    constexpr std::size_t longest = 1000;
    return name.size() > longest ? "..." + name.substr(name.size() - longest) : name;
}

} // namespace

std::unique_ptr<ArchiveReader> ArchiveReader::open(Contents& contents, std::string_view name,
                                                   const ArchiveLimits& limits)
{
    std::unique_ptr<ZipReader> files = ZipReader::open(contents, name);
    if (!files) {
        return nullptr;
    }
    std::unique_ptr<ArchiveReader> reader(new ArchiveReader(limits, contents.size()));
    reader->levels_.push_back({"", nullptr, std::move(files)});
    return reader;
}

const ArchivedFile* ArchiveReader::next()
{
    leave_file();
    while (!levels_.empty()) {
        Level& level = levels_.back();
        std::optional<ZipEntry> entry = level.files->next();
        if (!entry) {
            is_list_damaged_ |= level.files->is_list_damaged();
            has_too_many_files_ |= level.files->has_too_many_files();
            levels_.pop_back();
            continue;
        }
        work_.add(limits_.bytes_per_file);
        const bool is_folder = entry->name.ends_with('/') && entry->size == 0;
        if (!is_folder) {
            can_skip_file_ = entry->method != ZipEntry::stored || entry->is_size_confirmed;
            file_ = to_file(level, std::move(*entry));
            return &file_;
        }
    }
    return nullptr;
}

ArchivedFile ArchiveReader::to_file(const Level& level, ZipEntry entry)
{
    using State = FileInside::State;
    ArchivedFile file;
    file.name = level.name + shorten(entry.name);
    for (const std::string& name : entry.other_names) {
        file.other_names.push_back(level.name + shorten(name));
    }
    file.size = entry.size;
    file.is_listed = entry.is_listed;
    if (!entry.start) {
        file.state = State::missing;
        return file;
    }
    file.contents = contents_of(level, entry);
    if (entry.needs_password && (!file.contents || is_encrypted(entry, *file.contents))) {
        file.state = State::needs_password;
        file.contents.reset();
    } else if (!file.contents) {
        file.state = State::unknown_method;
    }
    return file;
}

// Gives nothing if ICE doesn't know the method.
std::unique_ptr<ArchivedContents> ArchiveReader::contents_of(const Level& level,
                                                             const ZipEntry& entry)
{
    Contents& archive = level.files->contents();
    if (entry.method == ZipEntry::stored || entry.packed_size == 0) {
        return std::make_unique<StoredContents>(archive, *entry.start, entry.packed_size, work_);
    }
    if (entry.method == ZipEntry::deflate || entry.method == ZipEntry::deflate64) {
        const auto kind =
            entry.method == ZipEntry::deflate ? Inflater::Kind::deflate : Inflater::Kind::deflate64;
        // The rules get memory for the whole file, so nobody should be able to make up its size.
        const bool is_possible = entry.size / best_packing <= entry.packed_size;
        return std::make_unique<UnpackedContents>(
            archive, *entry.start, kind,
            is_possible ? entry.size : entry.packed_size * best_packing, work_);
    }
    return ZipEntry::is_old(entry.method) ? unpack_old_file(archive, entry) : nullptr;
}

std::unique_ptr<ArchivedContents> ArchiveReader::unpack_old_file(Contents& archive,
                                                                 const ZipEntry& entry)
{
    if (entry.size > limits_.bytes_of_old_file) {
        has_large_old_file_ = true;
        return nullptr;
    }
    ByteStream packed(archive, *entry.start, archive.size());
    const auto size = static_cast<std::size_t>(entry.size);
    std::vector<std::uint8_t> bytes;
    if (entry.method == ZipEntry::shrink) {
        bytes = unpack_shrunk(packed, size);
    } else if (entry.method == ZipEntry::implode) {
        bytes = unpack_imploded(packed, size, (entry.flags & 2) != 0, (entry.flags & 4) != 0);
    } else {
        bytes = unpack_reduced(packed, size, entry.method - ZipEntry::reduce_1 + 1U);
    }
    const bool is_damaged = bytes.size() < size;
    return std::make_unique<SmallContents>(std::move(bytes), is_damaged, packed.place(), work_);
}

// Some programs don't care whether an archive says that a file needs a password. So an attacker
// can say that about a normal file, and hope that the scanner gives up. But encrypted data looks
// random, and nobody can unpack that to its end.
bool ArchiveReader::is_encrypted(const ZipEntry& entry, ArchivedContents& contents)
{
    if (entry.method == ZipEntry::stored) {
        return entry.packed_size != entry.size; // 12 bytes come in front of encrypted data
    }
    std::vector<std::uint8_t> block(64 * 1024);
    for (std::uint64_t place = 0; const std::size_t count = contents.read(place, block);) {
        place += count;
    }
    return contents.is_damaged() || contents.end_in_archive() != *entry.start + entry.packed_size;
}

void ArchiveReader::leave_file()
{
    if (file_.contents && can_skip_file_) {
        levels_.back().files->seen_until(file_.contents->end_in_archive());
    }
    file_ = {};
}

bool ArchiveReader::enter()
{
    std::unique_ptr<ZipReader> files = ZipReader::open(*file_.contents, file_.name);
    if (!files) {
        return false;
    }
    if (levels_.size() == limits_.depth) {
        is_too_deep_ = true;
        return true;
    }
    if (can_skip_file_) {
        levels_.back().files->seen_until(file_.contents->end_in_archive());
    }
    levels_.push_back({file_.name + " > ", std::move(file_.contents), std::move(files)});
    return true;
}

} // namespace ice
