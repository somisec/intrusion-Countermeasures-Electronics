// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include <exception>

namespace ice::platform {

ScanResult scan_file(FileHasher& hasher, const std::filesystem::path& path,
                     std::span<const HashList> lists)
{
    try {
        return check_hash(hasher.hash(path), lists);
    } catch (const std::exception& error) {
        ScanResult result;
        result.add({Verdict::error, "file reader", error.what()});
        return result;
    }
}

} // namespace ice::platform
