// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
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

    // More lines, for whoever wants to know exactly.
    std::vector<std::string> more{};

    // If this is about a file in an archive, its name.
    std::string file_inside{};

    // ICE has found commands or code. They only do something if the file is a script.
    bool is_about_scripts = false;
};

// The result of scanning one file. It starts out clean, and every finding can
// only make it worse. A verdict other than clean always has a reason behind it.
class ScanResult {
public:
    // Throws std::invalid_argument if the reason says "clean" or has empty texts.
    void add(Reason reason);

    // Says why the findings so far are a mistake, for example "it's part of
    // Windows". The verdict goes back to clean, but the reasons stay, so ICE can
    // still show what it ignored. A new finding ends the dismissal.
    //
    // Throws std::logic_error if there is no finding, or if a part of the file
    // couldn't be checked: ICE must never call such a file clean.
    void dismiss(std::string why);

    [[nodiscard]] Verdict verdict() const noexcept
    {
        return dismissed_because_.empty() ? worst_ : Verdict::clean;
    }
    [[nodiscard]] const std::vector<Reason>& reasons() const noexcept { return reasons_; }

    // Why the findings don't count, or an empty text if they do.
    [[nodiscard]] const std::string& dismissed_because() const noexcept
    {
        return dismissed_because_;
    }

    // The exact contents this result is about, or nothing if the file couldn't
    // be read. A file can change after a scan, and then the result says nothing
    // about it anymore.
    void set_sha256(const Sha256Digest& sha256) { sha256_ = sha256; }
    [[nodiscard]] const std::optional<Sha256Digest>& sha256() const noexcept { return sha256_; }

    // The file was clean the last time, and it hasn't changed since then. So ICE didn't read
    // it again, and the result has no hash.
    void set_unchanged() noexcept { unchanged_ = true; }
    [[nodiscard]] bool unchanged() const noexcept { return unchanged_; }

    // Only the hash was checked, because the file is the disk of a virtual machine.
    void set_rules_left_out() noexcept { rules_left_out_ = true; }
    [[nodiscard]] bool rules_left_out() const noexcept { return rules_left_out_; }

    // Something in an archive that ICE couldn't check, in plain words. The user has to know about
    // it, but the archive isn't worse because of that.
    void add_gap(std::string gap) { gaps_.push_back(std::move(gap)); }
    [[nodiscard]] const std::vector<std::string>& gaps() const noexcept { return gaps_; }

    // How many files there were in the archive. Nothing if this isn't one.
    void set_files_inside(std::uint64_t count) noexcept { files_inside_ = count; }
    [[nodiscard]] std::optional<std::uint64_t> files_inside() const noexcept
    {
        return files_inside_;
    }

private:
    Verdict worst_ = Verdict::clean;
    std::vector<Reason> reasons_;
    std::string dismissed_because_;
    std::optional<Sha256Digest> sha256_;
    bool unchanged_ = false;
    bool rules_left_out_ = false;
    std::vector<std::string> gaps_;
    std::optional<std::uint64_t> files_inside_;
};

} // namespace ice
