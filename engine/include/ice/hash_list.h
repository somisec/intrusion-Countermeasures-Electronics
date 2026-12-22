// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"
#include "ice/verdict.h"

#include <cstddef>
#include <istream>
#include <string>
#include <vector>

namespace ice {

// A list with the hashes of known malware. It never changes after it's made, so
// every thread can use it at the same time.
class HashList {
public:
    // The user sees the name when a file is on the list.
    HashList(std::string name, std::vector<Sha256Digest> hashes);

    [[nodiscard]] bool contains(const Sha256Digest& hash) const;
    [[nodiscard]] std::size_t size() const noexcept { return hashes_.size(); }
    [[nodiscard]] const std::string& name() const noexcept { return name_; }

private:
    std::string name_;

    // In sorted order, so contains() can skip half of what is left with every
    // step. A million hashes take 20 steps. A std::unordered_set is faster, but
    // needs twice the memory, and reading a file takes far longer than either.
    std::vector<Sha256Digest> hashes_;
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

// Everything a scan knows before it starts.
struct KnownFiles {
    std::vector<HashList> malware;
    HashList trusted{"trusted files", {}};
};

// Looks a file's hash up in every list of malware. If the user trusts the file,
// the findings are dismissed.
[[nodiscard]] ScanResult check_hash(const Sha256Digest& hash, const KnownFiles& known);

} // namespace ice
