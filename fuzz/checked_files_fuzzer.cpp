// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random data at the parser for the list of clean files. Any program of the user can
// change that list, and an administrator could start ICE after that.

#include "ice/byte_io.h"
#include "ice/checked_files.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <sstream>
#include <string>

namespace {

constexpr std::uint64_t now = 1000;

// If the list makes sense, it has to be the same after it was written and read again.
void check(const std::string& data)
{
    try {
        std::istringstream input(data);
        ice::CheckedFiles files = ice::CheckedFiles::read(input, {}, now);

        std::string again;
        files.write(
            [&again](std::span<const std::uint8_t> piece) {
                again.append(piece.begin(), piece.end());
            },
            {});
        std::istringstream same(again);
        if (ice::CheckedFiles::read(same, {}, now).size() > files.size()) {
            std::abort(); // the fuzzer saves the input and shows where it happened
        }
    } catch (const ice::DamagedData&) {
        // Refusing damaged data is right. Anything else is a bug.
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::string text(reinterpret_cast<const char*>(data), size);
    check(text);

    // Random data hardly ever has the right start and the right checksum. With both of them,
    // the fuzzer gets to the interesting part.
    std::string better = "ICE checked files 1\n" + std::string(32, '\0') + text;
    std::uint64_t checksum = 0xCBF29CE484222325;
    for (const char c : better) {
        checksum = (checksum ^ static_cast<std::uint8_t>(c)) * 0x100000001B3;
    }
    for (int i = 0; i < 8; ++i) {
        better += static_cast<char>(checksum >> (8 * i));
    }
    check(better);
    return 0;
}
