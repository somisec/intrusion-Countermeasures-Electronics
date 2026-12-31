// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/checked_files.h"
#include "ice/knowledge.h"
#include "ice/platform/checked_files_store.h"
#include "ice/platform/scan_worker.h"

#include <filesystem>
#include <mutex>
#include <optional>

// What ICE remembers about clean files from one scan to the next. There can only be one
// object of this kind at a time.
class RememberedFiles {
public:
    // `target` is what the scan looks at. With `check_all`, the scan reads every file again,
    // and ICE still remembers them for the next one.
    RememberedFiles(const ice::platform::WorkerSettings& settings, const ice::Knowledge& knowledge,
                    const std::filesystem::path& target, bool check_all);
    ~RememberedFiles();

    RememberedFiles(const RememberedFiles&) = delete;
    RememberedFiles& operator=(const RememberedFiles&) = delete;

    // For the scan. Gives nullptr if ICE can't remember anything about this target.
    [[nodiscard]] ice::CheckedFiles* files() { return store_ ? &files_ : nullptr; }

    // Writes everything down for the next scan. If the user presses Ctrl+C before that, this
    // happens on its own, so the work isn't lost. Gives false if there is nothing to write
    // down, or if it isn't possible.
    bool save();

    // Whether ICE didn't know any files before this scan, and the next one can use some.
    [[nodiscard]] bool started_from_nothing() const { return knew_nothing_ && saved_; }

    // Whether ICE could remember files if Windows counted the changes on this drive. An
    // administrator can turn that on.
    [[nodiscard]] bool needs_count_of_changes() const { return built_in_drive_ && !counted_; }

private:
    const bool built_in_drive_;
    const bool counted_;
    std::optional<ice::platform::CheckedFilesStore> store_;
    ice::CheckedFiles files_;
    const bool knew_nothing_;

    std::mutex one_at_a_time_; // because Ctrl+C can come at any moment
    bool saved_ = false;
};
