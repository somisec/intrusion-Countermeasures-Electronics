// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "ice/platform/signature.h"

#include <exception>

namespace ice::platform {

ScanResult scan_file(FileHasher& hasher, const std::filesystem::path& path, const KnownFiles& known)
{
    try {
        const Sha256Digest hash = hasher.hash(path);
        ScanResult result = check_hash(hash, known);

        // Lists of malware contain a genuine Windows file now and then, because
        // attackers use those too.
        if (result.verdict() == Verdict::malicious && is_part_of_windows(path, hash)) {
            result.dismiss("it's part of Windows, and Microsoft's signature on it is intact");
        }
        return result;
    } catch (const std::exception& error) {
        ScanResult result;
        result.add({Verdict::error, "file reader", error.what()});
        return result;
    }
}

} // namespace ice::platform
