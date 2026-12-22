// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "ice/platform/paths.h"
#include "ice/platform/signature.h"

#include <cstdint>
#include <exception>
#include <span>
#include <string>
#include <vector>

namespace ice::platform {

FileScanner::FileScanner(const Knowledge& knowledge)
    : knowledge_(knowledge), rules_(knowledge.rules->new_scan())
{
}

ScanResult FileScanner::scan(const std::filesystem::path& path)
{
    try {
        rules_->start();
        const Sha256Digest hash =
            hasher_.hash(path, [this](std::span<const std::uint8_t> block) { rules_->add(block); });
        std::vector<RuleInfo> matches;
        std::string problem;
        try {
            matches = rules_->finish();
        } catch (const std::exception& error) {
            problem = to_display(path) + ": " + error.what();
        }
        ScanResult result = judge(hash, matches, knowledge_);

        // Attackers use files from Windows too, so those end up on lists of
        // malware. And a rule can be wrong about any file.
        if (result.verdict() != Verdict::clean && is_part_of_windows(path, hash)) {
            result.dismiss("it's part of Windows, and Microsoft's signature on it is intact");
        }
        // Without the rules, only half of the work is done, so the file isn't clean.
        // For a dismissed file, that makes no difference.
        if (!problem.empty() && result.dismissed_because().empty()) {
            result.add({Verdict::error, "rules", problem});
        }
        return result;
    } catch (const std::exception& error) {
        ScanResult result;
        result.add({Verdict::error, "file reader", error.what()});
        return result;
    }
}

} // namespace ice::platform
