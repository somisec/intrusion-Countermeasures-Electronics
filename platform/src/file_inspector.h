// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/file_type.h"
#include "ice/rule_engine.h"
#include "ice/scan_messages.h"
#include "sha256_stream.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace ice::platform {

// Finds out everything about the contents of a file, one file after another. This only
// happens in the worker.
class FileInspector {
public:
    // The engine has to stay in memory as long as the inspector is in use.
    explicit FileInspector(const RuleEngine& rules);

    // Forgets the last file. `size` is how large the new one was when ICE opened it. With
    // `look_inside`, the report has everything that is inside a Windows program. Without it,
    // there is only what the score needs.
    void start(std::uint64_t size, std::string extension, bool look_inside);

    // Reads the next part of the file. Gives true at its end. `on_block` gets a call after
    // every block. Throws WindowsError if Windows doesn't give it the contents, and
    // std::logic_error without a call to start().
    [[nodiscard]] bool read(HANDLE file, std::uint64_t most_bytes,
                            const std::function<void()>& on_block);

    // How much it has read of this file.
    [[nodiscard]] std::uint64_t bytes() const noexcept { return bytes_; }

    // What it knows at the end of the file. The rules can need some time here.
    [[nodiscard]] FileReport report();

private:
    void add(std::span<const std::uint8_t> block);
    void read_program_in(HANDLE file);

    std::unique_ptr<RuleScan> rules_;
    std::vector<std::uint8_t> block_; // the part of the file that was just read

    std::string extension_;
    std::uint64_t size_ = 0;
    std::uint64_t bytes_ = 0;
    FileType type_ = FileType::unknown;
    bool rules_left_out_ = false;
    bool look_inside_ = false;
    std::vector<FoundSign> signs_;
    std::optional<LearnedScore> learned_;
    std::optional<ProgramInfo> program_;
    std::string program_problem_;
    std::optional<Sha256Stream> sha256_; // only from the start of a file to its end
};

} // namespace ice::platform
