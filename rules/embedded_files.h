// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/quarantine_record.h"

#include <cstdint>
#include <span>
#include <string_view>

namespace ice {

// A rule file inside the program.
struct EmbeddedFile {
    std::string_view name;
    bool needs_yara_x = false;
    std::span<const std::uint8_t> scrambled;
};

// embed_rules writes this list during the build.
extern const std::span<const EmbeddedFile> embedded_files;

// This isn't a secret. The rules contain pieces of malware, and scrambling keeps
// other antivirus programs from reacting to ice.exe because of them.
inline constexpr ScrambleKey embedded_key = {
    0x49, 0x43, 0x45, 0xA7, 0x3B, 0xD1, 0x68, 0x9E, 0x15, 0xF2, 0x84, 0x5C, 0xC9, 0x37, 0xEA, 0x71,
    0x0D, 0xB6, 0x53, 0xFC, 0x92, 0x2F, 0xDE, 0x46, 0xA3, 0x78, 0x1B, 0xE5, 0x6A, 0xC4, 0x9F, 0x30};

} // namespace ice
