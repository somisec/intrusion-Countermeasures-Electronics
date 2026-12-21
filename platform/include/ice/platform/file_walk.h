// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace ice::platform {

// A file that FileWalker came across.
struct FoundFile {
    std::filesystem::path path;
    std::uint64_t size = 0;
};

// Goes through a folder and everything in it, one file at a time:
//
//     FileWalker files(folder);
//     while (const auto file = files.next()) {
//         ...
//     }
//
// It doesn't follow links to other places, because those could send it round
// in circles. If a folder can't be opened, it makes a note and carries on.
class FileWalker {
public:
    // `start` can be a folder or a single file.
    // Throws WindowsError if it doesn't exist.
    explicit FileWalker(const std::filesystem::path& start);

    // The next file, or nothing when there are no more.
    [[nodiscard]] std::optional<FoundFile> next();

    // One message for every folder that couldn't be opened.
    [[nodiscard]] const std::vector<std::string>& unreadable_folders() const noexcept
    {
        return unreadable_folders_;
    }

    // How many files exist only in the cloud, for example in OneDrive.
    // The walk leaves them out, because reading one would download it.
    [[nodiscard]] std::uint64_t online_only_files() const noexcept { return online_only_files_; }

private:
    void read_folder(const std::filesystem::path& folder);

    std::vector<std::filesystem::path> folders_; // still to be opened
    std::vector<FoundFile> files_;               // found, but not handed out yet
    std::vector<std::string> unreadable_folders_;
    std::uint64_t online_only_files_ = 0;
};

} // namespace ice::platform
