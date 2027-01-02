// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/contents.h"
#include "ice/file_type.h"
#include "ice/rule_engine.h"
#include "ice/scan_messages.h"
#include "sha256_stream.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ice::platform {

// Finds out everything about the contents of a file, one file after another. It doesn't matter
// where they are: on the disk, or in an archive. This only happens in the worker.
class ContentsInspector {
public:
    // The engine has to stay in memory as long as the inspector is in use.
    explicit ContentsInspector(const RuleEngine& rules) : rules_(rules.new_scan()) {}

    // Forgets the last file. `size` is how large the new one is, as far as anybody knows.
    void start(std::uint64_t size, std::string extension);

    // The same for a text that isn't in a file, such as a script that is about to run. This takes
    // all of it at once.
    void read_text(std::string_view text);

    // Takes the next part of the file. It's only read once, for its hash and the rules. That's
    // faster, and nobody can change it in between.
    void add(std::span<const std::uint8_t> block);

    // How much of this file it has seen.
    [[nodiscard]] std::uint64_t bytes() const noexcept { return bytes_; }

    [[nodiscard]] FileType type() const noexcept { return type_; }

    // Whether this is the disk of a virtual machine, and only its hash counts.
    [[nodiscard]] bool rules_left_out() const noexcept { return rules_left_out_; }

    // Call this at the end of the file. Programs and shortcuts need another look, because what is
    // at their start says where to find the rest. With `look_inside`, the report has everything
    // that is in a program. Without it, there is only what the score needs.
    void look_again(Contents& contents, bool look_inside);

    // What it knows after that. The rules can need some time here.
    [[nodiscard]] FileReport report();

private:
    void read_program(Contents& contents, bool look_inside);

    std::unique_ptr<RuleScan> rules_;
    std::string extension_;
    std::uint64_t size_ = 0;
    std::uint64_t bytes_ = 0;
    bool is_file_ = true;
    FileType type_ = FileType::unknown;
    bool rules_left_out_ = false;
    std::vector<FoundSign> signs_;
    std::optional<LearnedScore> learned_;
    bool has_signature_ = false;
    std::optional<ProgramInfo> program_;
    std::string program_problem_;
    std::optional<ShortcutInfo> shortcut_;
    std::optional<Sha256Stream> sha256_; // only from the start of a file to its end
};

} // namespace ice::platform
