// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace ice {

// What a scan says about a file, ordered from best to worst.
// `error` is worse than `clean` on purpose: if a scan fails, we don't know
// what the file is, so we must never call it clean.
enum class Verdict { clean, error, suspicious, malicious };

[[nodiscard]] std::string_view to_string(Verdict verdict) noexcept;

// One reason behind a verdict. The user gets to read this.
struct Reason {
    Verdict verdict;
    std::string source; // the part that found it, for example "hash list"
    std::string detail; // what it found, in plain words
};

// The result of scanning one file. It starts out clean and can only get worse.
// Every verdict except clean has at least one reason behind it.
class ScanResult {
public:
    // Throws std::invalid_argument if the reason says "clean" or has empty texts.
    void add(Reason reason);

    [[nodiscard]] Verdict verdict() const noexcept { return verdict_; }
    [[nodiscard]] const std::vector<Reason>& reasons() const noexcept { return reasons_; }

private:
    Verdict verdict_ = Verdict::clean;
    std::vector<Reason> reasons_;
};

} // namespace ice
