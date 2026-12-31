// SPDX-License-Identifier: GPL-3.0-or-later
//
// Prints what ICE finds in ZIP files, so compare-with-zipfile.py can compare it with Python.
#include "ice/archive_reader.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <format>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

// The checksum that ZIP files use, CRC-32.
std::uint32_t add_to_checksum(std::uint32_t checksum, std::span<const std::uint8_t> bytes)
{
    static const auto table = [] {
        std::array<std::uint32_t, 256> result{};
        for (std::uint32_t i = 0; i < result.size(); ++i) {
            std::uint32_t value = i;
            for (int bit = 0; bit < 8; ++bit) {
                value = value >> 1 ^ ((value & 1) != 0 ? 0xEDB88320 : 0);
            }
            result[i] = value;
        }
        return result;
    }();
    checksum = ~checksum;
    for (const std::uint8_t byte : bytes) {
        checksum = checksum >> 8 ^ table[(checksum ^ byte) & 0xFF];
    }
    return ~checksum;
}

void print(const ice::ArchivedFile& file)
{
    using State = ice::FileInside::State;
    std::string result = file.state == State::needs_password   ? "needs-password"
                         : file.state == State::unknown_method ? "unknown-method"
                                                               : "missing";
    if (file.contents) {
        std::vector<std::uint8_t> block(1024 * 1024);
        std::uint32_t checksum = 0;
        std::uint64_t size = 0;
        while (const std::size_t count = file.contents->read(size, block)) {
            checksum = add_to_checksum(checksum, std::span(block).first(count));
            size += count;
        }
        result = std::format("{:08x} {}{}", checksum, size,
                             file.contents->is_damaged() ? " damaged" : "");
    }
    std::cout << (file.is_listed ? "" : "not-listed ") << result << '\t' << file.name << '\n';
}

} // namespace

int main(int argc, char* argv[])
{
    std::ios::sync_with_stdio(false);
    for (int i = 1; i < argc; ++i) {
        std::cout << "== " << argv[i] << '\n';
        try {
            std::ifstream input(argv[i], std::ios::binary);
            const std::vector<char> bytes{std::istreambuf_iterator<char>(input), {}};
            ice::MemoryContents contents(
                {reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()});
            const std::unique_ptr<ice::ArchiveReader> archive =
                ice::ArchiveReader::open(contents, argv[i]);
            if (!archive) {
                std::cout << "no-archive\n";
                continue;
            }
            while (const ice::ArchivedFile* const file = archive->next()) {
                print(*file);
            }
            if (archive->is_list_damaged()) {
                std::cout << "list-damaged\n";
            }
        } catch (const std::exception& error) {
            std::cout << "error " << error.what() << '\n';
        }
    }
}
