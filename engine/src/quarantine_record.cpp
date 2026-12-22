// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/quarantine_record.h"

#include "ice/byte_io.h"

#include <algorithm>
#include <stdexcept>
#include <string_view>

namespace ice {
namespace {

// The 1 at the end is the version. A new layout gets a new number, so ICE can
// still tell the old one apart.
constexpr std::string_view mark = "ICEQUAR1";

// Far more than a record needs. A damaged length can't make ICE ask for
// gigabytes of memory this way.
constexpr std::size_t largest_record = 1024 * 1024;

void write_text(ByteWriter& writer, std::string_view text)
{
    writer.number32(static_cast<std::uint32_t>(text.size()));
    for (const char character : text) {
        const auto byte = static_cast<std::uint8_t>(character);
        writer.bytes({&byte, 1});
    }
}

std::string read_text(ByteReader& reader)
{
    const std::span<const std::uint8_t> bytes = reader.bytes(reader.number32());
    return {bytes.begin(), bytes.end()};
}

template <std::size_t size>
void read_into(ByteReader& reader, std::array<std::uint8_t, size>& target)
{
    const std::span<const std::uint8_t> bytes = reader.bytes(size);
    std::copy(bytes.begin(), bytes.end(), target.begin());
}

} // namespace

std::vector<std::uint8_t> to_bytes(const QuarantineRecord& record)
{
    ByteWriter body;
    body.number32(static_cast<std::uint32_t>(record.original_path.size()));
    for (const char16_t unit : record.original_path) {
        body.number16(static_cast<std::uint16_t>(unit));
    }
    body.bytes(record.sha256);
    body.number64(record.size);
    write_text(body, record.reason);
    body.number64(record.moved_at);
    body.number64(record.created_at);
    body.number64(record.changed_at);
    body.number32(record.attributes);
    write_text(body, record.download_note);
    body.bytes(record.key);

    if (body.result().size() > largest_record) {
        throw std::length_error("there is too much to remember about this file");
    }

    ByteWriter all;
    for (const char character : mark) {
        const auto byte = static_cast<std::uint8_t>(character);
        all.bytes({&byte, 1});
    }
    all.number32(static_cast<std::uint32_t>(body.result().size()));
    all.bytes(body.result());
    return all.result();
}

std::size_t read_record_size(std::span<const std::uint8_t> start)
{
    ByteReader reader(start);
    const std::span<const std::uint8_t> found = reader.bytes(mark.size());
    if (!std::equal(found.begin(), found.end(), mark.begin(), mark.end(),
                    [](std::uint8_t byte, char character) {
                        return byte == static_cast<std::uint8_t>(character);
                    })) {
        throw DamagedData("this is not an ICE quarantine file");
    }

    const std::size_t size = reader.number32();
    if (size > largest_record) {
        throw DamagedData("the length of the record can't be right");
    }
    return size;
}

QuarantineRecord read_record(std::span<const std::uint8_t> data)
{
    ByteReader reader(data);
    QuarantineRecord record;

    const std::uint32_t path_length = reader.number32();
    for (std::uint32_t i = 0; i < path_length; ++i) {
        record.original_path += static_cast<char16_t>(reader.number16());
    }
    read_into(reader, record.sha256);
    record.size = reader.number64();
    record.reason = read_text(reader);
    record.moved_at = reader.number64();
    record.created_at = reader.number64();
    record.changed_at = reader.number64();
    record.attributes = reader.number32();
    record.download_note = read_text(reader);
    read_into(reader, record.key);

    if (reader.bytes_left() != 0) {
        throw DamagedData("the record is longer than it should be");
    }
    return record;
}

void scramble(std::span<std::uint8_t> data, const ScrambleKey& key, std::uint64_t position)
{
    auto next = static_cast<std::size_t>(position % key.size());
    for (std::uint8_t& byte : data) {
        byte ^= key[next];
        next = (next + 1) % key.size();
    }
}

} // namespace ice
