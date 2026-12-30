// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <span>
#include <string_view>

namespace ice {

// Disguised bytes inside the program. They are in many short pieces, because Visual Studio
// has a limit for the length of a text.
using EmbeddedBytes = std::span<const std::string_view>;

// A rule file inside the program.
struct EmbeddedFile {
    std::string_view name;
    bool needs_yara_x = false;
    EmbeddedBytes text;
};

// embed_rules writes both during the build.
extern const std::span<const EmbeddedFile> embedded_files;
extern const EmbeddedBytes embedded_families; // compiled, empty without YARA-X

// The rules have pieces of malware in them, and other antivirus programs would react to those. So
// every byte turns into another one, always the same for the same byte. That isn't a secret, and it
// shouldn't look like one: encrypted data looks random, and that's how malware hides its code.
[[nodiscard]] constexpr std::uint8_t disguise(std::uint8_t byte) noexcept
{
    return static_cast<std::uint8_t>(byte * 167U + 73U);
}
[[nodiscard]] constexpr std::uint8_t undisguise(std::uint8_t byte) noexcept
{
    return static_cast<std::uint8_t>((byte - 73U) * 23U); // 23 * 167 is 1, and 15 times 256
}
static_assert(undisguise(disguise(0)) == 0 && undisguise(disguise(1)) == 1 &&
              undisguise(disguise(255)) == 255);

} // namespace ice
