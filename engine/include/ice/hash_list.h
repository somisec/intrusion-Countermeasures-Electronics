// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <istream>
#include <span>
#include <string>
#include <vector>

namespace ice {

// The start of a hash. That is all a list needs: even with a million hashes on it,
// the chance that a harmless file has the same start as one of them is 1 in 10^22.
// And nobody can make such a file on purpose. A list with all 32 bytes would need
// almost three times the memory, all the time that ICE runs in the background.
using HashStart = std::array<std::uint8_t, 12>;

[[nodiscard]] HashStart start_of(const Sha256Digest& hash);

// A list with the hashes of known malware. It never changes after it's made, so
// every thread can use it at the same time.
class HashList {
public:
    // The user sees the name when a file is on the list.
    HashList(std::string name, std::vector<HashStart> hashes);

    [[nodiscard]] bool contains(const Sha256Digest& hash) const { return contains(start_of(hash)); }
    [[nodiscard]] bool contains(const HashStart& start) const;
    [[nodiscard]] std::size_t size() const noexcept { return hashes_.size(); }
    [[nodiscard]] const std::string& name() const noexcept { return name_; }

    // Everything that is on the list, without a gap. Two lists with the same hashes have the same
    // bytes.
    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept
    {
        return {reinterpret_cast<const std::uint8_t*>(hashes_.data()),
                hashes_.size() * sizeof(HashStart)};
    }

private:
    std::string name_;

    // In sorted order, so contains() can skip half of what is left with every
    // step. A million hashes take 20 steps. A std::unordered_set is faster, but
    // needs twice the memory, and reading a file takes far longer than either.
    std::vector<HashStart> hashes_;
};

// Reads a list with one SHA-256 per line. It skips empty lines, lines that start
// with # and the hash of an empty file. It throws std::runtime_error for any
// other line, and for a list without a single hash: a damaged list must not go
// unnoticed, because the scanner would quietly miss malware.
[[nodiscard]] HashList read_hash_list(std::istream& input, std::string name);

// The same for the files that the user trusts. This list may be empty.
[[nodiscard]] HashList read_trusted_list(std::istream& input, std::string name);

// The list that is always there. EICAR is a harmless file that every antivirus
// reports on purpose, so people can check that theirs works.
[[nodiscard]] HashList eicar_test_list();

} // namespace ice
