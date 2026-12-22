// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/hash_list.h"

#include <algorithm>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace ice {
namespace {

// Removes spaces, tabs and Windows' extra line-ending character.
std::string_view trim(std::string_view text)
{
    constexpr std::string_view blanks = " \t\r";

    const std::size_t first = text.find_first_not_of(blanks);
    if (first == std::string_view::npos) {
        return {};
    }
    const std::size_t last = text.find_last_not_of(blanks);
    return text.substr(first, last - first + 1);
}

std::vector<Sha256Digest> read_hashes(std::istream& input, const std::string& name)
{
    // The hash of a file with nothing in it. Such a file can't do harm, but its
    // hash sometimes ends up on a list, and then every empty file is reported.
    const Sha256Digest empty_file =
        parse_sha256("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").value();

    std::vector<Sha256Digest> hashes;
    std::string line;
    for (std::size_t line_number = 1; std::getline(input, line); ++line_number) {
        std::string_view text = line;

        // A file can start with an invisible mark that tells what kind it is.
        if (line_number == 1) {
            if (text.starts_with("PK\x03\x04")) {
                throw std::runtime_error(name +
                                         " is a zip file. Unpack it and use the text file inside");
            }
            if (text.starts_with("\xFF\xFE") || text.starts_with("\xFE\xFF")) {
                throw std::runtime_error(name +
                                         " is saved as UTF-16. Save it as UTF-8 and try again");
            }
            if (text.starts_with("\xEF\xBB\xBF")) {
                text.remove_prefix(3); // UTF-8, which is fine
            }
        }

        text = trim(text);
        if (text.empty() || text.starts_with('#')) {
            continue;
        }

        const auto hash = parse_sha256(text);
        if (!hash) {
            // Unpacking half a zip file can fill the missing part with zeros.
            if (text.find('\0') != std::string_view::npos) {
                throw std::runtime_error(name + " isn't complete. Download and unpack it again");
            }
            throw std::runtime_error(name + ", line " + std::to_string(line_number) +
                                     ": this is not a SHA-256 hash");
        }
        if (*hash != empty_file) {
            hashes.push_back(*hash);
        }
    }

    if (input.bad()) {
        throw std::runtime_error("can't read all of " + name);
    }
    return hashes;
}

} // namespace

HashList::HashList(std::string name, std::vector<Sha256Digest> hashes)
    : name_(std::move(name)), hashes_(std::move(hashes))
{
    std::ranges::sort(hashes_);
    const auto copies = std::ranges::unique(hashes_);
    hashes_.erase(copies.begin(), copies.end());
    hashes_.shrink_to_fit(); // a growing vector keeps room for more
}

bool HashList::contains(const Sha256Digest& hash) const
{
    return std::ranges::binary_search(hashes_, hash);
}

HashList read_hash_list(std::istream& input, std::string name)
{
    std::vector<Sha256Digest> hashes = read_hashes(input, name);
    if (hashes.empty()) {
        throw std::runtime_error(name + " has no hashes in it");
    }
    return {std::move(name), std::move(hashes)};
}

HashList read_trusted_list(std::istream& input, std::string name)
{
    std::vector<Sha256Digest> hashes = read_hashes(input, name);
    return {std::move(name), std::move(hashes)};
}

HashList eicar_test_list()
{
    return {
        "EICAR test file (harmless)",
        {parse_sha256("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f").value()}};
}

ScanResult check_hash(const Sha256Digest& hash, const KnownFiles& known)
{
    ScanResult result;
    result.set_sha256(hash);
    for (const HashList& list : known.malware) {
        if (list.contains(hash)) {
            result.add({Verdict::malicious, "hash list", "found on the list: " + list.name()});
        }
    }
    if (result.verdict() != Verdict::clean && known.trusted.contains(hash)) {
        result.dismiss("you trust this file");
    }
    return result;
}

} // namespace ice
