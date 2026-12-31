// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws damaged archives at the reader for ZIP files, also with archives in there.
#include "../tests/test_zip.h"
#include "ice/archive_reader.h"
#include "ice/contents.h"
#include "ice/unpacked_contents.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <source_location>
#include <string>
#include <vector>

namespace {

void check(bool is_true, std::source_location place = std::source_location::current())
{
    if (!is_true) {
        std::fprintf(stderr, "The check in line %u failed\n", static_cast<unsigned>(place.line()));
        std::abort();
    }
}

std::string intact_archive(unsigned int seed)
{
    TestZip inner;
    inner.add_deflated("setup.exe", "MZ this is not a program");
    inner.add("folder/", "");
    inner.add("text.txt", "text");

    TestZip archive;
    archive.add_deflated("a.txt", "aaa");
    if ((seed & 1) != 0) {
        archive.add("inner.zip", inner.build());
    }
    if ((seed & 2) != 0) {
        archive.add_deflated("packed.zip", inner.build());
    }
    if ((seed & 4) != 0) {
        archive.before = "something in front of it";
        archive.comment = "a comment";
    }
    if ((seed & 8) != 0) {
        TestZip::File& file = archive.add("other.txt", deflated("b"), TestZip::deflate64, 1);
        file.own.flags = TestZip::size_comes_later;
        file.own.packed_size = file.own.size = 0;
        file.after = "PK\x07\x08 and the size";
    }
    if ((seed & 2048) != 0) {
        archive.add("shrink.txt", shrunk("c"), TestZip::shrink, 1);
        archive.add("reduce.txt", reduced("d"), TestZip::reduce_4, 1);
        archive.add("implode.txt", imploded("e"), TestZip::implode, 1);
    }
    archive.files.back().times_on_list = (seed & 64) != 0 ? 5 : 1;
    archive.files.back().large = static_cast<TestZip::Large>(seed / 128 % 3);
    archive.has_large_end = (seed & 1024) != 0;
    if ((seed & 16) != 0) {
        archive.add_with_password("secret.txt");
        archive.add("hidden.txt", "hidden").times_on_list = 0;
    }
    return (seed & 32) != 0 ? archive.build() + inner.build() : archive.build();
}

} // namespace

// Random data hardly ever starts like a ZIP file. So this begins with archives that are intact,
// and comes back to them now and then.
extern "C" std::size_t LLVMFuzzerMutate(std::uint8_t* data, std::size_t size, std::size_t most);
extern "C" std::size_t LLVMFuzzerCustomMutator(std::uint8_t* data, std::size_t size,
                                               std::size_t most, unsigned int seed)
{
    if (size < 30 || seed % 5000 == 0) {
        const std::string archive = intact_archive(seed / 5000);
        if (archive.size() <= most) {
            std::ranges::copy(archive, data);
            return archive.size();
        }
    }
    return LLVMFuzzerMutate(data, size, most);
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    // With lower limits, there is time for many more archives.
    constexpr ice::ArchiveLimits limits{
        .bytes = 200'000, .bytes_per_byte = 10, .bytes_per_file = 200, .depth = 3};
    const std::uint64_t most_work = limits.bytes + limits.bytes_per_byte * size;
    // Even if a limit comes in the middle of something, there can't be much more than that.
    constexpr std::uint64_t one_step = 5'000'000;

    ice::MemoryContents contents({data, size});
    const std::string_view name = size % 2 == 0 ? "a.zip" : "a.bin";
    const std::unique_ptr<ice::ArchiveReader> archive =
        ice::ArchiveReader::open(contents, name, limits);
    if (!archive) {
        return 0;
    }
    std::vector<std::uint8_t> block(3000);
    try {
        while (const ice::ArchivedFile* const file = archive->next()) {
            check(archive->work() <= most_work);
            check((file->contents == nullptr) == (file->state != ice::FileInside::State::complete));
            if (!file->contents) {
                continue;
            }
            std::uint64_t place = 0;
            while (const std::size_t count = file->contents->read(place, block)) {
                place += count;
            }
            check(file->contents->size() == place);
            check(file->contents->end_in_archive() <= 2 * most_work);
            check(file->contents->read(place / 2, block) ==
                  std::min(place - place / 2, block.size()));
            archive->enter();
        }
    } catch (const ice::TooMuchToUnpack&) {
        check(archive->work() > most_work);
    }
    check(archive->work() <= most_work + one_step);
    return 0;
}
