// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

// A file in quarantine is stored as one new file with three parts:
//
//     start_size bytes   a mark that says "this is an ICE quarantine file",
//                        and how long the record is
//     the record         what ICE needs to know to put the file back
//     the contents       of the original file, scrambled

namespace ice {

using ScrambleKey = std::array<std::uint8_t, 32>;

struct QuarantineRecord {
    // Exactly as Windows had it. File names don't have to be valid text, so
    // converting it to UTF-8 could lose something.
    std::u16string original_path;
    Sha256Digest sha256{};
    std::uint64_t size = 0;
    std::string reason; // why the file is here, for the user

    // Windows' own numbers for times and attributes. ICE only passes them on.
    std::uint64_t moved_at = 0;
    std::uint64_t created_at = 0;
    std::uint64_t changed_at = 0;
    std::uint32_t attributes = 0;

    // Windows puts a hidden note on downloaded files, and warns before it opens
    // them. Without it, a restored file would look safer than it is.
    std::string download_note;

    ScrambleKey key{};
};

// The mark at the start plus the length of the record.
inline constexpr std::size_t start_size = 12;

// The start and the record, ready to be written to a file.
[[nodiscard]] std::vector<std::uint8_t> to_bytes(const QuarantineRecord& record);

// Reads the first start_size bytes and gives the length of the record.
// Throws DamagedData if this isn't an ICE quarantine file.
[[nodiscard]] std::size_t read_record_size(std::span<const std::uint8_t> start);

// Reads the record itself. Throws DamagedData if it doesn't make sense.
[[nodiscard]] QuarantineRecord read_record(std::span<const std::uint8_t> data);

// Mixes the contents with the key, so the file can't run and other antivirus
// programs leave it alone. Doing it twice gives the original back. It doesn't
// keep anything secret: the key is stored in the same file.
// `position` is where `data` starts in the original file.
void scramble(std::span<std::uint8_t> data, const ScrambleKey& key, std::uint64_t position);

} // namespace ice
