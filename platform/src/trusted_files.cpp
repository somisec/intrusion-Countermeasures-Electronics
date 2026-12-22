// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/trusted_files.h"

#include "ice/platform/file_hash.h"
#include "ice/platform/paths.h"
#include "open_file.h"

#include <windows.h>

#include <cstdint>
#include <format>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace ice::platform {

TrustedFiles::TrustedFiles(const std::filesystem::path& list) : list_(to_long_path(list)) {}

HashList TrustedFiles::read() const
{
    const std::string name = to_display(list_.filename());
    if (GetFileAttributesW(list_.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return {name, {}};
    }
    std::ifstream input(list_, std::ios::binary);
    if (!input) {
        throw std::runtime_error(
            std::format("can't open the list of trusted files, {}", to_display(list_)));
    }
    return read_trusted_list(input, name);
}

bool TrustedFiles::add(const std::filesystem::path& file)
{
    const std::filesystem::path path = to_long_path(file);
    const Sha256Digest hash = hash_file(path);
    if (read().contains(hash)) {
        return false;
    }

    CreateDirectoryW(list_.parent_path().c_str(), nullptr); // it may exist already
    OpenFile output(list_, FILE_APPEND_DATA | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, OPEN_ALWAYS);
    std::string text;
    if (output.size() == 0) {
        text = "# ICE doesn't report these files. To stop trusting one, delete its two lines.\r\n";
    }
    // The empty line keeps the files apart. It also ends a last line that somebody
    // edited by hand.
    text += std::format("\r\n# {}\r\n{}\r\n", to_display(path), to_hex(hash));
    output.write(std::vector<std::uint8_t>(text.begin(), text.end()));
    return true;
}

} // namespace ice::platform
