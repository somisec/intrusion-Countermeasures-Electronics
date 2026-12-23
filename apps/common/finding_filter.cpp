// SPDX-License-Identifier: GPL-3.0-or-later
#include "finding_filter.h"

#include "wording.h"

#include "ice/sha256.h"

#include <cstddef>
#include <exception>

namespace {

// So many findings only come from a rule that is far too broad. After that, ICE starts
// to repeat itself, but it doesn't fill the memory.
constexpr std::size_t most_findings = 10'000;

bool is_trusted(const ice::platform::TrustedFiles& trusted, const ice::ScanResult& result)
{
    try {
        return result.sha256() && trusted.read().contains(*result.sha256());
    } catch (const std::exception&) {
        return false; // the list is damaged. Then it's better to say too much
    }
}

} // namespace

bool FindingFilter::is_news(const std::filesystem::path& path, const ice::ScanResult& result)
{
    const std::scoped_lock lock(mutex_);
    if (result.verdict() == ice::Verdict::clean) {
        told_.erase(path);
    }
    if (result.verdict() < ice::Verdict::suspicious || is_trusted(trusted_, result)) {
        return false;
    }

    // Suspicious text can be in a file that keeps growing, and that's not news every
    // time. But malware with other contents is always worth a message.
    std::string finding = describe(path, result);
    if (result.verdict() == ice::Verdict::malicious && result.sha256()) {
        finding += ice::to_hex(*result.sha256());
    }
    if (told_.size() >= most_findings) {
        told_.clear();
    }
    std::string& told = told_[path];
    if (told == finding) {
        return false;
    }
    told = std::move(finding);
    return true;
}

void FindingFilter::forget(const std::filesystem::path& path)
{
    const std::scoped_lock lock(mutex_);
    told_.erase(path);
}
