// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace ice {

// The core of Windows can report every program that starts or ends, and every file with code in it
// that a program loads. That's for the whole PC, and every program has a say in some of it, such as
// its command. So these functions check everything, and throw DamagedData if a report makes no
// sense.
//
// Microsoft describes the reports under the names Process_TypeGroup1 and Image_Load. A newer
// Windows may add something at their end.

// A program that has started or ended.
struct ProcessReport {
    std::uint32_t process = 0; // after its end, Windows can give another program the same number
    std::uint32_t parent = 0;
    std::string user{}; // such as S-1-5-21-...-1001. Empty for a few parts of Windows
    std::string name{}; // of its file, without the folder. See is_called()
    std::u16string command{};

    // Windows cuts off the rest of a longer command.
    static constexpr std::size_t longest_command = 1024;
};
[[nodiscard]] ProcessReport read_process_report(std::span<const std::uint8_t> report);

// A file with code in it that a program has loaded, such as a library. The first one is the file of
// the program itself.
struct LoadReport {
    std::uint32_t process = 0;
    std::u16string file{}; // such as \Device\HarddiskVolume3\Windows\explorer.exe
};
[[nodiscard]] LoadReport read_load_report(std::span<const std::uint8_t> report);

// Whether this can be the file of a program with this name. A process report only has one half of
// every letter in the name, so a few different names look the same.
[[nodiscard]] bool is_called(const std::u16string& file, const std::string& name);

} // namespace ice
