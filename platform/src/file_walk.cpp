// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_walk.h"

#include "folder_contents.h"
#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"

#include <windows.h>

#include <format>
#include <system_error>
#include <utility>

namespace ice::platform {

FileWalker::FileWalker(const std::filesystem::path& start)
{
    const std::filesystem::path path = to_long_path(start);

    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD code = GetLastError();
        throw WindowsError(std::format("can't open {}", to_display(path)), code);
    }

    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        folders_.push_back(path);
    } else {
        std::error_code failed;
        const std::uintmax_t size = std::filesystem::file_size(path, failed);
        files_.push_back({path, failed ? 0 : size});
    }
}

std::optional<FoundFile> FileWalker::next()
{
    // Open folders until one of them has a file in it.
    while (files_.empty()) {
        if (folders_.empty()) {
            return std::nullopt;
        }
        FolderContents contents = read_folder(folders_.back());
        folders_.pop_back();

        for (FolderContents::Item& folder : contents.folders) {
            folders_.push_back(std::move(folder.path));
        }
        for (FolderContents::Item& file : contents.files) {
            files_.push_back({std::move(file.path), file.size});
        }
        online_only_files_ += contents.online_only_files;
        if (!contents.problem.empty()) {
            unreadable_folders_.push_back(std::move(contents.problem));
        }
    }

    FoundFile file = std::move(files_.back());
    files_.pop_back();
    return file;
}

} // namespace ice::platform
