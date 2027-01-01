// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "contents_inspector.h"
#include "file_contents.h"
#include "ice/archive_reader.h"
#include "ice/rule_engine.h"
#include "ice/scan_messages.h"

#include <windows.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ice::platform {

// Finds out everything about a file, one file after another. If it's an archive, it also looks at
// every file in there. This only happens in the worker.
class FileInspector {
public:
    // The engine has to stay in memory as long as the inspector is in use.
    explicit FileInspector(const RuleEngine& rules);

    // Forgets the last file. `size` is how large the new one was when ICE opened it. With
    // `look_inside`, the report has everything that is inside a Windows program.
    void start(std::uint64_t size, std::string extension, bool look_inside);

    struct Listener {
        std::function<void()> on_progress; // gets a call every now and then
        std::function<void(const FileInside&)> on_file_inside;
    };

    // Reads the next part of the file, and gives true when it doesn't need the file anymore. The
    // bytes that come out of an archive count as well.
    //
    // Throws WindowsError if Windows doesn't give it the contents, and std::logic_error without a
    // call to start().
    [[nodiscard]] bool read(HANDLE file, std::uint64_t most_bytes, const Listener& listener);

    // Does the same with a text that isn't in a file.
    void read_text(std::string_view text);

    // How much it has read of this file, and of what is in there.
    [[nodiscard]] std::uint64_t bytes() const noexcept
    {
        return file_bytes_ + (archive_ ? archive_->work() : 0);
    }

    // What it knows after that. The rules can need some time here.
    [[nodiscard]] FileReport report();

private:
    [[nodiscard]] bool read_file(HANDLE file, std::uint64_t stop_at, const Listener& listener);
    void open_archive();
    [[nodiscard]] bool read_archive(const Listener& listener);
    void end_file_inside(const Listener& listener);
    void tell(const Listener& listener, FileInside::State state, bool is_archive);

    ContentsInspector inspector_;
    std::vector<std::uint8_t> block_; // the part of a file that was just read
    FileContents contents_{nullptr, 0};

    enum class State { nothing, reading, at_the_end };
    State state_ = State::nothing;
    std::string extension_;
    bool look_inside_ = false;
    std::uint64_t file_bytes_ = 0;
    std::size_t bytes_in_block_ = 0; // from the last read

    // Only for an archive.
    std::unique_ptr<ArchiveReader> archive_;
    FileReport report_; // about the archive itself
    const ArchivedFile* file_inside_ = nullptr;
    std::uint64_t place_ = 0; // in this file
    std::chrono::steady_clock::duration time_{};
};

} // namespace ice::platform
