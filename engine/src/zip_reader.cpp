// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/zip_reader.h"

#include <algorithm>
#include <array>
#include <string_view>
#include <utility>

namespace ice {
namespace {

// The buffer of ReadAhead.
constexpr std::size_t size_of_buffer = 64 * 1024;

// Everything in a ZIP file starts with one of these.
constexpr std::uint32_t mark_of_header = 0x04034B50;     // PK 3 4
constexpr std::uint32_t mark_of_record = 0x02014B50;     // PK 1 2
constexpr std::uint32_t mark_of_end = 0x06054B50;        // PK 5 6
constexpr std::uint32_t mark_of_large_end = 0x06064B50;  // PK 6 6
constexpr std::uint32_t mark_of_way_to_end = 0x07064B50; // PK 6 7

constexpr std::size_t size_of_header = 30;
constexpr std::size_t size_of_record = 46;
constexpr std::size_t size_of_end = 22;
constexpr std::size_t size_of_large_end = 56;
constexpr std::size_t size_of_way_to_end = 20;

// There can be a comment of up to 64 KB after the end.
constexpr std::size_t longest_end = size_of_end + 0xFFFF;

// The lowest byte comes first. After the end of the bytes, there are only zeros.
std::uint64_t number(std::span<const std::uint8_t> bytes, std::size_t place, std::size_t size)
{
    std::uint64_t result = 0;
    for (std::size_t i = size; i > 0; --i) {
        const std::size_t next = place + i - 1;
        result = result << 8 | (next < bytes.size() ? bytes[next] : 0);
    }
    return result;
}

std::vector<std::uint8_t> read_part(Contents& contents, std::uint64_t place, std::size_t size)
{
    std::vector<std::uint8_t> bytes(size);
    bytes.resize(contents.read(place, bytes));
    return bytes;
}

// Without a note that a name is UTF-8, it's in the code page of the first IBM PC. The first 128
// characters are the same.
std::string to_utf8(std::span<const std::uint8_t> name, bool is_utf8)
{
    if (is_utf8) {
        return {name.begin(), name.end()};
    }
    constexpr std::u16string_view more =
        u"ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐"
        u"└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00A0";
    static_assert(more.size() == 128);
    std::string text;
    for (const std::uint8_t byte : name) {
        const char16_t code = byte < 0x80 ? byte : more[byte - 0x80U];
        if (code < 0x80) {
            text += static_cast<char>(code);
        } else if (code < 0x800) {
            text += static_cast<char>(0xC0 | code >> 6);
            text += static_cast<char>(0x80 | (code & 0x3F));
        } else {
            text += static_cast<char>(0xE0 | code >> 12);
            text += static_cast<char>(0x80 | (code >> 6 & 0x3F));
            text += static_cast<char>(0x80 | (code & 0x3F));
        }
    }
    return text;
}

// A list with more details about a file. This looks for one of them, and gives its contents.
std::span<const std::uint8_t> find_detail(std::span<const std::uint8_t> details, std::uint16_t kind)
{
    while (details.size() >= 4) {
        const std::size_t size = std::min<std::size_t>(number(details, 2, 2), details.size() - 4);
        if (number(details, 0, 2) == kind) {
            return details.subspan(4, size);
        }
        details = details.subspan(4 + size);
    }
    return {};
}

// Large numbers don't fit in the old fields. Then those are full, and the real numbers follow in
// one of the details, always in the same order. It only has the ones that didn't fit.
class LargeNumbers {
public:
    // The details have to stay in memory as long as this is in use.
    explicit LargeNumbers(std::span<const std::uint8_t> details) : left_(find_detail(details, 1)) {}
    explicit LargeNumbers(std::vector<std::uint8_t>&&) = delete;

    [[nodiscard]] std::uint64_t instead_of(std::uint64_t old_number)
    {
        if (old_number != 0xFFFFFFFF || left_.size() < 8) {
            return old_number;
        }
        const std::uint64_t result = number(left_, 0, 8);
        left_ = left_.subspan(8);
        return result;
    }

private:
    std::span<const std::uint8_t> left_;
};

// The header of a file and its record on the list have the same part in the middle. After that
// comes the name, and then the details.
constexpr std::size_t start_in_header = 6;
constexpr std::size_t start_in_record = 8;

ZipEntry to_entry(std::span<const std::uint8_t> middle, std::span<const std::uint8_t> name,
                  std::span<const std::uint8_t> details)
{
    const std::uint64_t flags = number(middle, 0, 2);
    constexpr std::uint16_t encrypted_by_winzip = 99;
    LargeNumbers large(details);
    ZipEntry entry;
    entry.name = to_utf8(name, (flags & 0x800) != 0);
    // Programs that don't trust the code page add the name in UTF-8. It comes after a version and a
    // checksum.
    constexpr std::size_t start_of_name = 5;
    if (const auto more = find_detail(details, 0x7075); more.size() > start_of_name) {
        const std::string better = to_utf8(more.subspan(start_of_name), true);
        if (better != entry.name) {
            entry.other_names.push_back(std::exchange(entry.name, better));
        }
    }
    entry.flags = static_cast<std::uint16_t>(flags);
    entry.method = static_cast<std::uint16_t>(number(middle, 2, 2));
    entry.needs_password = (flags & 1) != 0 || entry.method == encrypted_by_winzip;
    entry.size = large.instead_of(number(middle, 16, 4));
    entry.packed_size = large.instead_of(number(middle, 12, 4));
    return entry;
}

// The mark of a header can also be somewhere by chance, for example in a program that reads ZIP
// files. Then the numbers after it make no sense.
bool looks_real(std::span<const std::uint8_t> header)
{
    const std::uint64_t method = number(header, 8, 2);
    const std::uint64_t name_size = number(header, 26, 2);
    return name_size > 0 && name_size < 4096 && (method <= 20 || (method >= 93 && method <= 99));
}

} // namespace

// Everything in here takes places from the archive itself, and those can be anything. So this is
// where they get checked.
std::span<const std::uint8_t> ReadAhead::peek(std::uint64_t place, std::size_t count)
{
    if (place >= contents_.size()) {
        return {};
    }
    if (place < start_ || place - start_ > buffer_.size() ||
        buffer_.size() - (place - start_) < count) {
        buffer_.resize(size_of_buffer);
        buffer_.resize(contents_.read(place, buffer_));
        start_ = place;
    }
    return std::span(buffer_).subspan(static_cast<std::size_t>(place - start_));
}

std::size_t ReadAhead::read(std::uint64_t place, std::span<std::uint8_t> into)
{
    if (into.size() > size_of_buffer) {
        return place < contents_.size() ? contents_.read(place, into) : 0;
    }
    const std::span<const std::uint8_t> bytes = peek(place, into.size());
    const std::size_t count = std::min(into.size(), bytes.size());
    std::ranges::copy(bytes.first(count), into.begin());
    return count;
}

bool is_called_zip(std::string_view name) noexcept
{
    constexpr std::string_view ending = ".zip";
    return name.size() >= ending.size() &&
           std::ranges::equal(name.substr(name.size() - ending.size()), ending, {}, [](char c) {
               return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
           });
}

std::unique_ptr<ZipReader> ZipReader::open(Contents& contents, std::string_view name)
{
    std::unique_ptr<ZipReader> reader(new ZipReader(contents));
    if (reader->find_list()) {
        return reader;
    }
    // Somebody has cut it off or damaged its list. That's no reason to give up, because every file
    // has its own header as well.
    reader->is_list_damaged_ = true;
    if (number(read_part(contents, 0, 4), 0, 4) == mark_of_header) {
        return reader;
    }
    if (is_called_zip(name)) {
        reader->next_entry_ = reader->next();
    }
    return reader->next_entry_ ? std::move(reader) : nullptr;
}

// The end of the file says where the list is.
bool ZipReader::find_list()
{
    const std::uint64_t size = contents_.size();
    const auto length = static_cast<std::size_t>(std::min<std::uint64_t>(size, longest_end));
    const std::vector<std::uint8_t> last = read_part(contents_, size - length, length);

    // The last one counts. There can be another one in the comment, but nobody needs to try
    // thousands of them. Some fake ZIP files miss a part of it, and Windows doesn't mind.
    int tries = 10;
    for (std::size_t i = last.size(); i > 0 && tries > 0; --i) {
        const std::span<const std::uint8_t> end = std::span(last).subspan(i - 1);
        if (end.front() != 'P' || number(end, 0, 4) != mark_of_end) {
            continue;
        }
        --tries;
        const std::uint64_t place = size - length + i - 1;
        const std::uint64_t list_size = number(end, 12, 4);
        const std::uint64_t offset = number(end, 16, 4);
        if (read_list(place - std::min(place, list_size), place, offset)) {
            return true;
        }
        // Large ZIP files have a second version of this in front of it.
        if (place < size_of_way_to_end) {
            continue;
        }
        const auto way = read_part(contents_, place - size_of_way_to_end, size_of_way_to_end);
        if (number(way, 0, 4) != mark_of_way_to_end) {
            continue;
        }
        const std::uint64_t before = place - size_of_way_to_end;
        for (const std::uint64_t large_place :
             {number(way, 8, 8), before - std::min<std::uint64_t>(before, size_of_large_end)}) {
            const auto large_end = read_part(contents_, large_place, size_of_large_end);
            if (number(large_end, 0, 4) == mark_of_large_end) {
                const std::uint64_t large_size = number(large_end, 40, 8);
                if (read_list(large_place - std::min(large_place, large_size), large_place,
                              number(large_end, 48, 8))) {
                    return true;
                }
            }
        }
    }
    return false;
}

bool ZipReader::read_list(std::uint64_t start, std::uint64_t end, std::uint64_t offset)
{
    const auto starts_here = [this](std::uint64_t place) {
        return number(read_part(list_, place, 4), 0, 4) == mark_of_record;
    };
    const std::uint64_t size = end - start;
    if (!starts_here(start)) {
        if (!starts_here(offset)) {
            return false;
        }
        start = offset;
    }
    // If something is in front of the archive, such as a program, all places are wrong by this.
    // It can also be below 0 here, and then the numbers go around.
    const std::uint64_t in_front = start - offset;
    for (std::uint64_t place = start; place - start < size;) {
        std::array<std::uint8_t, size_of_record> record{};
        if (list_.read(place, record) < record.size() || number(record, 0, 4) != mark_of_record) {
            constexpr std::uint32_t mark_of_signature = 0x05054B50; // PK 5 5
            is_list_damaged_ = number(record, 0, 4) != mark_of_signature;
            break;
        }
        if (records_.size() == most_files) {
            has_too_many_files_ = true;
            break;
        }
        const std::uint64_t name_size = number(record, 28, 2);
        const std::uint64_t details_size = number(record, 30, 2);
        const std::uint64_t comment_size = number(record, 32, 2);
        std::uint64_t header = number(record, 42, 4);
        if (header == 0xFFFFFFFF) {
            const auto details = read_part(list_, place + size_of_record + name_size,
                                           static_cast<std::size_t>(details_size));
            LargeNumbers large(details);
            static_cast<void>(large.instead_of(number(record, 24, 4)));
            static_cast<void>(large.instead_of(number(record, 20, 4)));
            header = large.instead_of(header);
        }
        records_.push_back({in_front + header, place});
        place += size_of_record + name_size + details_size + comment_size;
    }
    // Some programs have already counted what is in front of the archive.
    if (in_front != 0 && !records_.empty() && !read_header(records_.front().header) &&
        read_header(records_.front().header - in_front)) {
        for (Record& record : records_) {
            record.header -= in_front;
        }
    }
    // Most lists are already in this order.
    std::ranges::stable_sort(records_, {}, &Record::header);
    return true;
}

std::optional<ZipEntry> ZipReader::next()
{
    if (next_entry_) {
        return std::exchange(next_entry_, std::nullopt);
    }
    while (true) {
        if (std::optional<ZipEntry> found = search()) {
            return found;
        }
        const bool has_record = next_record_ < records_.size();
        const std::uint64_t end = has_record ? records_[next_record_].header : contents_.size();
        if (seen_until_ < end) {
            search_from_ = seen_until_; // nobody has said what is here
            search_to_ = end;
            seen_until_ = end;
        } else if (has_record) {
            ++next_record_;
            return read(records_[next_record_ - 1]);
        } else {
            return std::nullopt;
        }
    }
}

void ZipReader::seen_until(std::uint64_t place) noexcept
{
    seen_until_ = std::max(seen_until_, place);
    search_from_ = std::max(search_from_, place);
}

ZipEntry ZipReader::read(const Record& record)
{
    const auto fixed = read_part(list_, record.place, size_of_record);
    const std::uint64_t name_size = number(fixed, 28, 2);
    const auto rest = read_part(list_, record.place + size_of_record,
                                static_cast<std::size_t>(name_size + number(fixed, 30, 2)));
    const auto name = std::span(rest).first(std::min<std::size_t>(name_size, rest.size()));
    ZipEntry entry = to_entry(std::span(fixed).subspan(start_in_record), name,
                              std::span(rest).subspan(name.size()));

    std::optional<Header> header = read_header(record.header);
    if (!header) {
        return entry;
    }
    seen_until(record.header + sizeof(mark_of_header)); // so that nobody finds it a second time
    ZipEntry& own = header->entry;
    entry.start = own.start;
    if (own.name != entry.name &&
        std::ranges::find(entry.other_names, own.name) == entry.other_names.end()) {
        entry.other_names.push_back(own.name);
    }
    entry.is_size_confirmed = header->has_size && own.packed_size == entry.packed_size;
    // Data from the old methods doesn't say where it ends. So the size makes a difference there,
    // and the flags as well.
    const bool is_other_old_file =
        ZipEntry::is_old(entry.method) &&
        (own.flags != entry.flags || (header->has_size && own.size != entry.size));
    if (own.method != entry.method || own.needs_password != entry.needs_password ||
        (header->has_size && !entry.is_size_confirmed) || is_other_old_file) {
        next_entry_ = std::move(own); // a second opinion
    }
    return entry;
}

std::optional<ZipReader::Header> ZipReader::read_header(std::uint64_t place)
{
    const auto fixed = read_part(contents_, place, size_of_header);
    if (fixed.size() < size_of_header || number(fixed, 0, 4) != mark_of_header) {
        return std::nullopt;
    }
    const std::uint64_t name_size = number(fixed, 26, 2);
    const std::uint64_t details_size = number(fixed, 28, 2);
    const auto rest = read_part(contents_, place + size_of_header,
                                static_cast<std::size_t>(name_size + details_size));
    if (rest.size() < name_size + details_size) {
        return std::nullopt;
    }
    Header header;
    header.entry = to_entry(std::span(fixed).subspan(start_in_header),
                            std::span(rest).first(name_size), std::span(rest).subspan(name_size));
    header.entry.start = place + size_of_header + name_size + details_size;
    // Some programs only know the size after they have written the file. Then it comes there.
    constexpr std::uint64_t size_comes_later = 8;
    header.has_size = (number(fixed, 6, 2) & size_comes_later) == 0;
    return header;
}

// Looks for headers that nobody has pointed to.
std::optional<ZipEntry> ZipReader::search()
{
    constexpr std::string_view mark = "PK\x03\x04";
    while (search_from_ < search_to_ && search_to_ - search_from_ >= size_of_header) {
        const std::span<const std::uint8_t> bytes = contents_.peek(search_from_, size_of_header);
        if (bytes.size() < size_of_header) {
            break;
        }
        const std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        const std::size_t found = text.find(mark);
        if (found == std::string_view::npos) {
            search_from_ += bytes.size() - (mark.size() - 1); // it can lie across the border
            continue;
        }
        const std::uint64_t place = search_from_ + found;
        if (place >= search_to_) {
            break;
        }
        search_from_ = place + mark.size();
        if (!looks_real(contents_.peek(place, size_of_header))) {
            continue;
        }
        if (std::optional<Header> header = read_header(place)) {
            ZipEntry& entry = header->entry;
            entry.is_listed = false;
            if (!header->has_size) {
                entry.packed_size = contents_.size() - *entry.start;
            }
            return std::move(entry);
        }
    }
    search_from_ = search_to_;
    return std::nullopt;
}

} // namespace ice
