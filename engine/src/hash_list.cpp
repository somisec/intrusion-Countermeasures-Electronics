// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/hash_list.h"

#include <cstring>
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

} // namespace

HashList::HashList(std::string name) : name_(std::move(name)) {}

void HashList::add(const Sha256Digest& hash)
{
    hashes_.insert(hash);
}

bool HashList::contains(const Sha256Digest& hash) const
{
    return hashes_.contains(hash);
}

std::size_t HashList::FirstBytes::operator()(const Sha256Digest& hash) const noexcept
{
    std::size_t number = 0;
    std::memcpy(&number, hash.data(), sizeof(number));
    return number;
}

HashList read_hash_list(std::istream& input, std::string name)
{
    HashList list(std::move(name));

    std::string line;
    for (std::size_t line_number = 1; std::getline(input, line); ++line_number) {
        std::string_view text = line;

        // Text files can start with an invisible mark that tells their encoding.
        if (line_number == 1) {
            if (text.starts_with("\xFF\xFE") || text.starts_with("\xFE\xFF")) {
                throw std::runtime_error(list.name() +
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
            throw std::runtime_error(list.name() + ", line " + std::to_string(line_number) +
                                     ": this is not a SHA-256 hash");
        }
        list.add(*hash);
    }

    if (input.bad()) {
        throw std::runtime_error("can't read all of " + list.name());
    }
    return list;
}

HashList eicar_test_list()
{
    HashList list("EICAR test file (harmless)");
    list.add(
        parse_sha256("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f").value());
    return list;
}

ScanResult check_hash(const Sha256Digest& hash, std::span<const HashList> lists)
{
    ScanResult result;
    result.set_sha256(hash);
    for (const HashList& list : lists) {
        if (list.contains(hash)) {
            result.add({Verdict::malicious, "hash list", "found on the list: " + list.name()});
        }
    }
    return result;
}

} // namespace ice
