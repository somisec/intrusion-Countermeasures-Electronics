// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_type.h"

#include "open_file.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace ice::platform {

FileType type_of_file(const std::filesystem::path& path)
{
    std::vector<std::uint8_t> start(start_for_type);
    const std::size_t count = open_for_reading(path).read(start);
    return type_of(std::span(start).first(count));
}

} // namespace ice::platform
