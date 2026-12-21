// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_walk.h"

#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"

#include <windows.h>

#include <format>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

// std::filesystem can walk through folders too, but it stops at the first
// problem and can't tell which files exist only in the cloud. Asking Windows
// directly solves both.

namespace ice::platform {
namespace {

// Closes a folder search. FindClose is the only function that may do that.
class FolderSearch {
public:
    explicit FolderSearch(HANDLE handle) noexcept : handle_(handle) {}

    ~FolderSearch()
    {
        if (valid()) {
            FindClose(handle_);
        }
    }

    FolderSearch(const FolderSearch&) = delete;
    FolderSearch& operator=(const FolderSearch&) = delete;

    [[nodiscard]] bool valid() const noexcept { return handle_ != INVALID_HANDLE_VALUE; }
    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

private:
    HANDLE handle_;
};

// Puts a name behind a folder. It joins them as plain text on purpose: with
// std::filesystem's /, a strange name like "C:x" would replace the whole path.
std::filesystem::path join(const std::filesystem::path& folder, std::wstring_view name)
{
    std::wstring path = folder.wstring();
    if (!path.ends_with(L'\\')) {
        path += L'\\';
    }
    path += name;
    return path;
}

bool has(const WIN32_FIND_DATAW& entry, DWORD attributes)
{
    return (entry.dwFileAttributes & attributes) != 0;
}

std::uint64_t size_of(const WIN32_FIND_DATAW& entry)
{
    return (static_cast<std::uint64_t>(entry.nFileSizeHigh) << 32) | entry.nFileSizeLow;
}

// A folder that only points to another place, such as a junction.
// OneDrive folders carry a similar mark, but those are real folders.
bool is_folder_link(const WIN32_FIND_DATAW& entry)
{
    return has(entry, FILE_ATTRIBUTE_REPARSE_POINT) &&
           IsReparseTagNameSurrogate(entry.dwReserved0) != 0;
}

// A file without contents of its own: a link to another file, or one of the
// placeholders Windows makes for Store apps.
bool is_file_link(const WIN32_FIND_DATAW& entry)
{
    return has(entry, FILE_ATTRIBUTE_REPARSE_POINT) && size_of(entry) == 0;
}

// Only Windows itself can set these two marks. Any program can set the older
// FILE_ATTRIBUTE_OFFLINE, so malware could use that one to be left alone.
bool is_online_only(const WIN32_FIND_DATAW& entry)
{
    return has(entry, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN);
}

} // namespace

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
        const std::filesystem::path folder = std::move(folders_.back());
        folders_.pop_back();
        read_folder(folder);
    }

    FoundFile file = std::move(files_.back());
    files_.pop_back();
    return file;
}

void FileWalker::read_folder(const std::filesystem::path& folder)
{
    WIN32_FIND_DATAW entry{};
    const FolderSearch search(FindFirstFileExW(join(folder, L"*").c_str(), FindExInfoBasic, &entry,
                                               FindExSearchNameMatch, nullptr,
                                               FIND_FIRST_EX_LARGE_FETCH));
    if (!search.valid()) {
        const DWORD code = GetLastError();
        if (code != ERROR_FILE_NOT_FOUND) { // that one only means an empty drive
            unreadable_folders_.push_back(
                WindowsError(std::format("can't open {}", to_display(folder)), code).what());
        }
        return;
    }

    do {
        const std::wstring_view name = entry.cFileName;
        if (name == L"." || name == L"..") {
            continue; // the folder itself and the one above it
        }

        if (has(entry, FILE_ATTRIBUTE_DIRECTORY)) {
            if (!is_folder_link(entry)) {
                folders_.push_back(join(folder, name));
            }
        } else if (is_online_only(entry)) {
            ++online_only_files_;
        } else if (!is_file_link(entry)) {
            files_.push_back({join(folder, name), size_of(entry)});
        }
    } while (FindNextFileW(search.get(), &entry));

    const DWORD code = GetLastError();
    if (code != ERROR_NO_MORE_FILES) {
        unreadable_folders_.push_back(
            WindowsError(std::format("can't read all of {}", to_display(folder)), code).what());
    }
}

} // namespace ice::platform
