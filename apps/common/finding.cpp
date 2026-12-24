// SPDX-License-Identifier: GPL-3.0-or-later
#include "finding.h"

#include <algorithm>
#include <stdexcept>

bool is_blocked(const ice::ScanResult& result)
{
    return result.verdict() == ice::Verdict::malicious && !result.sha256();
}

Finding to_finding(const std::filesystem::path& path, const ice::ScanResult& result)
{
    const auto reason =
        std::ranges::find(result.reasons(), result.verdict(), &ice::Reason::verdict);
    if (result.verdict() < ice::Verdict::suspicious || !result.sha256() ||
        reason == result.reasons().end()) {
        throw std::logic_error("this result has no finding");
    }
    return {path, result.verdict(), *result.sha256(), reason->detail};
}
