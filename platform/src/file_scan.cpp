// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "ice/platform/signature.h"

#include <cstdint>
#include <exception>
#include <span>

namespace ice::platform {

FileScanner::FileScanner(const Knowledge& knowledge)
    : knowledge_(knowledge), rules_(knowledge.rules)
{
}

ScanResult FileScanner::scan(const std::filesystem::path& path)
{
    try {
        rules_.start();
        const Sha256Digest hash =
            hasher_.hash(path, [this](std::span<const std::uint8_t> block) { rules_.add(block); });
        ScanResult result = judge(hash, rules_.finish(), knowledge_);

        // Attackers use files from Windows too, so those end up on lists of
        // malware. And a rule can be wrong about any file.
        if (result.verdict() != Verdict::clean && is_part_of_windows(path, hash)) {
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
