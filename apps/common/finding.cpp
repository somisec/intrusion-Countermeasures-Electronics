// SPDX-License-Identifier: GPL-3.0-or-later
#include "finding.h"

#include "wording.h"

#include "ice/command_line.h"
#include "ice/platform/text.h"

#include <algorithm>
#include <format>
#include <stdexcept>

bool is_blocked(const ice::ScanResult& result)
{
    return result.verdict() == ice::Verdict::malicious && !result.sha256();
}

bool is_only_a_text(const std::filesystem::path& path, const ice::ScanResult& result)
{
    return std::ranges::all_of(result.reasons(), [&path](const ice::Reason& reason) {
        const std::string name = reason.file_inside.empty()
                                     ? ice::platform::to_utf8(path.filename().native())
                                     : reason.file_inside;
        return reason.is_about_scripts && !ice::can_run(name);
    });
}

Finding to_finding(const std::filesystem::path& path, const ice::ScanResult& result)
{
    const auto reason =
        std::ranges::find(result.reasons(), result.verdict(), &ice::Reason::verdict);
    if (result.verdict() < ice::Verdict::suspicious || !result.sha256() ||
        reason == result.reasons().end()) {
        throw std::logic_error("this result has no finding");
    }
    const bool is_archive = !reason->file_inside.empty();
    return {path, result.verdict(), *result.sha256(),
            is_archive ? std::format("in {}: {}", name_inside(reason->file_inside), reason->detail)
                       : reason->detail,
            is_archive};
}

std::string warning_about_archives(const std::vector<Finding>& findings)
{
    if (std::ranges::none_of(findings, &Finding::is_archive)) {
        return {};
    }
    return "ICE can't take a single file out of an archive, so it moves the whole archive. ";
}
