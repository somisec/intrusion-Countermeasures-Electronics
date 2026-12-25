// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random data at the parts that look at the first bytes and at the name of a file. The
// first byte says how long the name is.
#include "ice/file_type.h"
#include "ice/misleading_name.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    std::span<const std::uint8_t> rest(data, size);
    if (rest.empty()) {
        return 0;
    }
    const std::size_t length = std::min<std::size_t>(rest.front(), rest.size() - 1);
    const std::string_view name(reinterpret_cast<const char*>(data) + 1, length);
    rest = rest.subspan(1 + length);

    const ice::FileType type = ice::type_of(rest);
    static_cast<void>(ice::to_string(type));
    static_cast<void>(ice::is_virtual_disk(type, name));
    static_cast<void>(ice::misleading_name(type, name));
    static_cast<void>(ice::misleading_name(ice::FileType::windows_program, name));
    return 0;
}
