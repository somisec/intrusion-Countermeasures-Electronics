// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/hash_list.h"
#include "ice/sha256.h"

#include <filesystem>
#include <string_view>

namespace ice::platform {

// The files that the user trusts, in a text file that is easy to read and edit:
//
//     # C:\Program Files\Git\mingw64\bin\xz.exe
//     ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
//
// What counts is the hash, so ICE trusts exactly these contents. If the file
// changes, or if malware takes its name, ICE reports it again.
class TrustedFiles {
public:
    explicit TrustedFiles(const std::filesystem::path& list);

    // Everything on the list. Without a list, nothing is trusted yet.
    // Throws std::runtime_error if the list is damaged.
    [[nodiscard]] HashList read() const;

    // Puts a file on the list. Gives false if it was there already.
    bool add(const std::filesystem::path& file);

    // The same for something that isn't always a file, such as a script. The name is only for the
    // user.
    bool add(const Sha256Digest& hash, std::string_view name);

    // Where the list is.
    [[nodiscard]] const std::filesystem::path& list() const noexcept { return list_; }

private:
    std::filesystem::path list_;
};

} // namespace ice::platform
