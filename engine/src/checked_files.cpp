// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/checked_files.h"

#include "ice/byte_io.h"

#include <algorithm>
#include <istream>
#include <string_view>
#include <type_traits>
#include <utility>

namespace ice {
namespace {

using File = CheckedFiles::File;

// The data starts with this line. A new version of the format gets a new number.
constexpr std::string_view first_line = "ICE checked files 3\n";
constexpr std::size_t size_of_header = first_line.size() + 32 + 32 + 8 + 8;
constexpr std::size_t size_of_checksum = 8;

// So many files are read or written at once.
constexpr std::size_t files_in_a_block = 40'000;

// A small and fast checksum, called FNV-1a. It notices damage, for example after a power
// cut. It's no protection against somebody who changes the data on purpose, and neither
// would a better one be: that person can calculate it as well.
class Checksum {
public:
    void update(std::span<const std::uint8_t> data) noexcept
    {
        for (const std::uint8_t byte : data) {
            value_ = (value_ ^ byte) * 0x100000001B3;
        }
    }
    [[nodiscard]] std::uint64_t value() const noexcept { return value_; }

private:
    std::uint64_t value_ = 0xCBF29CE484222325;
};

// A File has no gaps between its members, so its bytes can go to the disk as they are.
static_assert(std::is_trivially_copyable_v<File>);

std::span<const std::uint8_t> bytes_of(std::span<const File> files)
{
    return {reinterpret_cast<const std::uint8_t*>(files.data()), files.size_bytes()};
}

std::vector<std::uint8_t> read_bytes(std::istream& input, std::size_t count)
{
    std::vector<std::uint8_t> bytes(count);
    input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(count));
    if (static_cast<std::size_t>(input.gcount()) != count) {
        throw DamagedData("the list of checked files ends too early");
    }
    return bytes;
}

} // namespace

CheckedFiles::CheckedFiles(CheckedFiles&& other) noexcept
    : started_(other.started_), known_(std::move(other.known_)), use_known_(other.use_known_),
      new_(std::move(other.new_)), new_count_(other.new_count_),
      not_clean_(std::move(other.not_clean_))
{
}

const File* CheckedFiles::find(const FileMark& mark) const
{
    if (!can_find_files()) {
        return nullptr;
    }
    const auto place = std::ranges::lower_bound(known_, mark, {}, &File::mark);
    return place != known_.end() && place->mark == mark ? &*place : nullptr;
}

void CheckedFiles::add(const File& file)
{
    const std::scoped_lock lock(mutex_);
    if (known_.size() + new_count_ >= most_files) {
        return;
    }
    if (new_count_ % files_in_a_block == 0) {
        new_.emplace_back().reserve(files_in_a_block);
    }
    new_.back().push_back(file);
    ++new_count_;
}

void CheckedFiles::forget(const FileMark& mark)
{
    const std::scoped_lock lock(mutex_);
    not_clean_.insert(mark);
}

std::size_t CheckedFiles::size() const
{
    const std::scoped_lock lock(mutex_);
    return known_.size() + new_count_;
}

bool CheckedFiles::has_new_files() const
{
    const std::scoped_lock lock(mutex_);
    return new_count_ > 0;
}

bool CheckedFiles::has_changed() const
{
    const std::scoped_lock lock(mutex_);
    return new_count_ > 0 || std::ranges::any_of(not_clean_, [this](const FileMark& mark) {
               return std::ranges::binary_search(known_, mark, {}, &File::mark);
           });
}

void CheckedFiles::write(const Put& put, const CheckedWith& with)
{
    const std::scoped_lock lock(mutex_);

    // Sorting every block on its own and then taking the smallest file from all of them
    // needs no extra memory.
    std::vector<std::span<const File>> sources;
    for (std::vector<File>& block : new_) {
        std::ranges::sort(block, {}, &File::mark);
        sources.emplace_back(block);
    }
    sources.emplace_back(known_);

    // The same file can come up twice, for example if it has two names.
    const auto for_each_file = [this, &sources](auto use) {
        std::vector<std::span<const File>> left = sources;
        const File* last = nullptr;
        while (true) {
            std::span<const File>* smallest = nullptr;
            for (std::span<const File>& source : left) {
                if (!source.empty() &&
                    (smallest == nullptr || source.front().mark < smallest->front().mark)) {
                    smallest = &source;
                }
            }
            if (smallest == nullptr) {
                return;
            }
            const File& file = smallest->front();
            if ((last == nullptr || last->mark != file.mark) && !not_clean_.contains(file.mark)) {
                use(file);
            }
            last = &file;
            *smallest = smallest->subspan(1);
        }
    };
    std::uint64_t count = 0;
    for_each_file([&count](const File&) { ++count; });

    Checksum checksum;
    const auto put_and_count = [&](std::span<const std::uint8_t> bytes) {
        checksum.update(bytes);
        put(bytes);
    };
    ByteWriter header;
    header.bytes({reinterpret_cast<const std::uint8_t*>(first_line.data()), first_line.size()});
    header.bytes(with.rules);
    header.bytes(with.lists);
    header.number64(started_);
    header.number64(count);
    put_and_count(header.result());

    std::vector<File> block;
    block.reserve(files_in_a_block);
    for_each_file([&](const File& file) {
        block.push_back(file);
        if (block.size() == files_in_a_block) {
            put_and_count(bytes_of(block));
            block.clear();
        }
    });
    put_and_count(bytes_of(block));

    ByteWriter end;
    end.number64(checksum.value());
    put(end.result());
}

CheckedFiles CheckedFiles::read(std::istream& input, const CheckedWith& with, std::uint64_t now)
{
    Checksum checksum;
    const std::vector<std::uint8_t> header = read_bytes(input, size_of_header);
    checksum.update(header);
    ByteReader reader(header);
    const auto line = reader.bytes(first_line.size());
    if (!std::ranges::equal(line, first_line, {}, {},
                            [](char c) { return static_cast<std::uint8_t>(c); })) {
        throw DamagedData("this isn't a list of checked files");
    }
    const bool same_rules = std::ranges::equal(reader.bytes(with.rules.size()), with.rules);
    const bool same_lists = std::ranges::equal(reader.bytes(with.lists.size()), with.lists);
    const std::uint64_t started = reader.number64();
    const std::uint64_t count = reader.number64();
    if (!same_rules || started > now || now - started > longest_time) {
        return CheckedFiles(now);
    }
    if (count > most_files) {
        throw DamagedData("the list of checked files is too long");
    }

    CheckedFiles result(started);
    std::vector<File>& files = result.known_;
    while (files.size() < count) {
        // Growing step by step means that a wrong number can't take all of the memory.
        const std::size_t old_size = files.size();
        const std::size_t block =
            std::min(files_in_a_block, static_cast<std::size_t>(count) - old_size);
        const std::vector<std::uint8_t> bytes = read_bytes(input, block * sizeof(File));
        checksum.update(bytes);
        ByteReader block_reader(bytes);
        for (std::size_t i = 0; i < block; ++i) {
            File& file = files.emplace_back();
            std::ranges::copy(block_reader.bytes(file.mark.size()), file.mark.begin());
            std::ranges::copy(block_reader.bytes(file.hash.size()), file.hash.begin());
            file.type = static_cast<FileType>(block_reader.bytes(1).front());
            for (bool* const detail : {&file.rules_left_out, &file.is_archive, &file.has_gaps}) {
                *detail = block_reader.bytes(1).front() != 0;
            }
        }
    }
    const std::vector<std::uint8_t> end = read_bytes(input, size_of_checksum);
    if (ByteReader(end).number64() != checksum.value()) {
        throw DamagedData("the list of checked files is damaged");
    }
    if (input.peek() != std::istream::traits_type::eof() ||
        !std::ranges::is_sorted(files, {}, &File::mark)) {
        throw DamagedData("the list of checked files is damaged");
    }
    if (!same_lists) {
        std::erase_if(files, [](const File& file) { return file.is_archive; });
    }
    return result;
}

} // namespace ice
