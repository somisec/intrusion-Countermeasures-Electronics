// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/verdict.h"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace ice {

std::string_view to_string(Verdict verdict) noexcept
{
    switch (verdict) {
    case Verdict::clean:
        return "clean";
    case Verdict::error:
        return "error";
    case Verdict::suspicious:
        return "suspicious";
    case Verdict::malicious:
        return "malicious";
    }
    return "unknown";
}

void ScanResult::add(Reason reason)
{
    if (reason.verdict == Verdict::clean) {
        throw std::invalid_argument("a clean verdict doesn't take a reason");
    }
    if (reason.source.empty() || reason.detail.empty()) {
        throw std::invalid_argument("a reason needs a source and a detail");
    }

    // Store the reason first. If that runs out of memory, the verdict must not
    // have changed yet, or we would have a verdict without a reason.
    const Verdict verdict = reason.verdict;
    reasons_.push_back(std::move(reason));
    worst_ = std::max(worst_, verdict);
    dismissed_because_.clear();
}

void ScanResult::dismiss(std::string why)
{
    if (why.empty()) {
        throw std::logic_error("dismissing a finding needs an explanation");
    }
    const bool incomplete = std::ranges::any_of(
        reasons_, [](const Reason& reason) { return reason.verdict == Verdict::error; });
    if (reasons_.empty() || incomplete) {
        throw std::logic_error("only a complete scan with a finding can be dismissed");
    }
    dismissed_because_ = std::move(why);
}

} // namespace ice
