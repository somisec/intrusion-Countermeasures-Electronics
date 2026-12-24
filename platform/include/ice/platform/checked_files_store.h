// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/checked_files.h"
#include "ice/sha256.h"

#include <filesystem>

namespace ice::platform {

// Keeps the memory for clean files on the disk between two scans. Each set of rules has a
// file of its own. So a single scan with other rules doesn't destroy anything.
class CheckedFilesStore {
public:
    // `rules` stands for the rules, and for the version of ICE.
    CheckedFilesStore(std::filesystem::path folder, const Sha256Digest& rules);

    // Gives an empty memory if there is none yet. Throws std::runtime_error if there is one,
    // but ICE can't read it.
    [[nodiscard]] CheckedFiles load() const;

    // Throws WindowsError if that isn't possible. Then the old memory is still there.
    void save(CheckedFiles& files) const;

private:
    void remove_old_ones() const noexcept;

    std::filesystem::path folder_;
    std::filesystem::path file_;
    Sha256Digest rules_;
};

// Whether a file or folder is on a drive that is built into this PC. Only there can ICE rely
// on what it remembers.
//
// People also use USB drives with other PCs, where somebody else is the administrator. That
// person can change a file without leaving a trace. The same goes for folders on other PCs.
[[nodiscard]] bool is_on_built_in_drive(const std::filesystem::path& path);

// Whether Windows counts the changes on the drive of a file or folder. Without that, ICE
// can't know whether a file is still the same. platform/src/file_state.h explains it.
[[nodiscard]] bool drive_counts_changes(const std::filesystem::path& path);

} // namespace ice::platform
