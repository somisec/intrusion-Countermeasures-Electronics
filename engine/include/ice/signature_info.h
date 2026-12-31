// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>

namespace ice {

// What a digital signature says about a file. It proves who has signed the file, and that nobody
// has changed it since then. It doesn't prove that the file is harmless: criminals steal
// certificates, or buy one.
struct SignatureInfo {
    enum class State : std::uint8_t {
        none,
        genuine,
        changed,     // somebody has changed the file after that
        not_trusted, // Windows doesn't know who vouches for the signer. It can be homemade
        unchecked,   // the program is in an archive, and Windows only checks files on the disk
    };
    State state = State::none;
    std::string signer;      // such as "Mozilla Corporation". Only believe it if it's genuine
    bool is_windows = false; // genuine, and Microsoft calls the file a part of Windows

    bool operator==(const SignatureInfo&) const = default;
};

} // namespace ice
