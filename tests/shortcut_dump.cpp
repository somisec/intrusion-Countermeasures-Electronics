// SPDX-License-Identifier: GPL-3.0-or-later
//
// Prints what ICE finds in the shortcuts of a folder, so compare-shortcuts.ps1 can compare it with
// Windows.
#include "ice/byte_io.h"
#include "ice/contents.h"
#include "ice/shortcut_reader.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <system_error>
#include <vector>

namespace {

std::string to_utf8(const std::filesystem::path& path)
{
    const std::u8string text = path.u8string();
    return {text.begin(), text.end()};
}

void print(const std::filesystem::path& path)
{
    std::cout << to_utf8(path) << '\t';
    try {
        std::ifstream input(path, std::ios::binary);
        const std::vector<char> bytes{std::istreambuf_iterator<char>(input), {}};
        ice::MemoryContents contents(
            {reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()});
        const ice::ShortcutInfo shortcut = ice::read_shortcut(contents);
        for (const std::string& target : shortcut.targets) {
            std::cout << target << '|';
        }
        std::cout << '\t' << shortcut.arguments << '\t' << shortcut.extra_bytes << '\n';
    } catch (const ice::DamagedData& error) {
        std::cout << "error: " << error.what() << '\n';
    }
}

} // namespace

int main(int argc, char* argv[])
{
    std::error_code error;
    constexpr auto options = std::filesystem::directory_options::skip_permission_denied;
    for (int i = 1; i < argc; ++i) {
        for (std::filesystem::recursive_directory_iterator file(argv[i], options, error), end;
             !error && file != end; file.increment(error)) {
            if (file->path().extension() == ".lnk") {
                print(file->path());
            }
        }
    }
}
