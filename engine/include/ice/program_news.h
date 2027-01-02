// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace ice {

// ice-service.exe gets to know every program that starts on the PC. This is what it tells ICE in
// the background about the programs of one user.
//
// All files are written in the way of the core of Windows, such as
// \Device\HarddiskVolume3\Windows\explorer.exe.

struct ProgramStarted {
    std::uint32_t process = 0;
    std::uint64_t time =
        0; // in the way of Windows. 0 if the program was running before the service
    std::u16string file{};
    std::u16string command{};
    bool is_cut = false; // the command is longer than this

    std::uint32_t parent = 0;
    std::u16string parent_file{}; // empty if nobody knows it

    // A program can say that another one is its parent, to hide where it comes from. Then this is
    // the one that has really started it. Empty if it's the parent.
    std::u16string real_parent_file{};

    bool operator==(const ProgramStarted&) const = default;
};

// A running program has loaded a file with code in it, such as a library. The service leaves out
// those from the folders of Windows that only an administrator can change.
struct CodeLoaded {
    std::uint32_t process = 0;
    std::u16string file{};

    bool operator==(const CodeLoaded&) const = default;
};

// There was so much going on that something got lost.
struct NewsLost {
    bool operator==(const NewsLost&) const = default;
};

using ProgramNews = std::variant<ProgramStarted, CodeLoaded, NewsLost>;

[[nodiscard]] std::vector<std::uint8_t> to_bytes(const ProgramNews& news);

// Throws DamagedData if the message makes no sense.
[[nodiscard]] ProgramNews read_program_news(std::span<const std::uint8_t> message);

} // namespace ice
