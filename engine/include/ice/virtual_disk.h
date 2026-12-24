// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace ice {

// How many bytes from the start of a file is_virtual_disk() needs.
inline constexpr std::size_t start_of_virtual_disk = 72;

// Whether a file is the disk of a virtual machine, or its memory, as VirtualBox, VMware and
// QEMU store them. `extension` is the end of its name, such as ".vdi".
//
// The rules leave these files out if they are large. They would find what is on the disk,
// such as the attack tools that come with Kali Linux. But that can only run inside the
// virtual machine.
//
// An attacker can make another file look like this. But then its name has to end in ".vdi"
// as well, and neither Windows nor a web server would run it. Disks that Windows can open on
// its own, such as .vhdx and .iso, aren't left out.
[[nodiscard]] bool is_virtual_disk(std::string_view extension,
                                   std::span<const std::uint8_t> start) noexcept;

// Whether the name alone would fit.
[[nodiscard]] bool has_name_of_virtual_disk(std::string_view extension) noexcept;

} // namespace ice
