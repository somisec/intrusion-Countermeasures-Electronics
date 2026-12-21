// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"
#include "ice/verdict.h"

#include <cstddef>
#include <istream>
#include <span>
#include <string>
#include <unordered_set>

namespace ice {

// A list with the hashes of known malware.
class HashList {
public:
    // The user sees the name when a file is on the list.
    explicit HashList(std::string name);

    void add(const Sha256Digest& hash);

    [[nodiscard]] bool contains(const Sha256Digest& hash) const;
    [[nodiscard]] std::size_t size() const noexcept { return hashes_.size(); }
    [[nodiscard]] const std::string& name() const noexcept { return name_; }

private:
    // std::unordered_set sorts its contents into buckets by a number. A SHA-256
    // already looks random, so its first bytes work well as that number.
    struct FirstBytes {
        std::size_t operator()(const Sha256Digest& hash) const noexcept;
    };

    std::string name_;
    std::unordered_set<Sha256Digest, FirstBytes> hashes_;
};

// Reads a list with one SHA-256 per line. It skips empty lines and lines that
// start with #. Any other line throws std::runtime_error: a damaged list must
// not go unnoticed, because the scanner would quietly miss malware.
[[nodiscard]] HashList read_hash_list(std::istream& input, std::string name);

// The list that is always there. EICAR is a harmless file that every antivirus
// reports on purpose, so people can check that theirs works.
[[nodiscard]] HashList eicar_test_list();

// Looks a file's hash up in every list.
[[nodiscard]] ScanResult check_hash(const Sha256Digest& hash, std::span<const HashList> lists);

} // namespace ice
