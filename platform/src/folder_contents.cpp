// SPDX-License-Identifier: GPL-3.0-or-later
#include "folder_contents.h"

#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"
#include "unique_handle.h"

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <format>
#include <string>
#include <string_view>

// std::filesystem can read folders too, but it stops at the first problem, and it can't
// tell which files exist only in the cloud. Asking Windows directly solves both.

namespace ice::platform {
namespace {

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

using Kind = PathInfo::Kind;

// `tag` says what kind of link it is, if it is one.
Kind kind_of(DWORD attributes, DWORD tag, std::uint64_t size)
{
    const bool link = (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        // Some folders only point to another place, such as junctions. OneDrive
        // folders carry a similar mark, but those are real folders.
        return link && IsReparseTagNameSurrogate(tag) ? Kind::left_out : Kind::folder;
    }
    // A link without contents of its own leads to another file, or it's one of the
    // placeholders that Windows makes for Store apps.
    return link && size == 0 ? Kind::left_out : Kind::file;
}

// Only Windows itself can set these two marks. Any program can set the older
// FILE_ATTRIBUTE_OFFLINE, so malware could use that one to be left alone.
bool is_online_only(DWORD attributes)
{
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           (attributes & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN)) !=
               0;
}

std::uint64_t to_number(LARGE_INTEGER value)
{
    return static_cast<std::uint64_t>(std::max<LONGLONG>(value.QuadPart, 0));
}

void add_entry(const std::filesystem::path& folder, const FILE_FULL_DIR_INFO& entry,
               FolderContents& contents)
{
    const std::wstring_view name(entry.FileName, entry.FileNameLength / sizeof(wchar_t));
    if (name == L"." || name == L"..") {
        return; // the folder itself and the one above it
    }
    if (is_online_only(entry.FileAttributes)) {
        ++contents.online_only_files;
        return;
    }

    // Windows notes two times for changes. "Last write" is the one that everybody sees,
    // and many programs set it to an old date when they unpack or copy a file. The
    // other one also moves on when something gets a new name or place.
    const std::uint64_t written = to_number(entry.LastWriteTime);
    const std::uint64_t changed = to_number(entry.ChangeTime);
    const std::uint64_t size = to_number(entry.EndOfFile);
    // For links, Windows puts the tag in the field for the "extended attributes".
    switch (kind_of(entry.FileAttributes, entry.EaSize, size)) {
    case Kind::folder:
        contents.folders.push_back({join(folder, name), 0, changed > written ? changed : 0});
        break;
    case Kind::file:
        contents.files.push_back({join(folder, name), size,
                                  std::max({written, changed, to_number(entry.CreationTime)})});
        break;
    default:
        break;
    }
}

} // namespace

FolderContents read_folder(const std::filesystem::path& folder)
{
    FolderContents contents;
    const UniqueHandle handle(CreateFileW(
        folder.c_str(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!handle.valid()) {
        const DWORD code = GetLastError();
        contents.problem =
            WindowsError(std::format("can't open {}", to_display(folder)), code).what();
        return contents;
    }

    // Windows gives as many entries at once as fit in here. They need this alignment.
    std::vector<std::uint64_t> buffer(64 * 1024 / sizeof(std::uint64_t));
    const DWORD size = static_cast<DWORD>(buffer.size() * sizeof(buffer.front()));
    while (GetFileInformationByHandleEx(handle.get(), FileFullDirectoryInfo, buffer.data(), size)) {
        const auto* position = reinterpret_cast<const std::byte*>(buffer.data());
        while (true) {
            const auto* entry = reinterpret_cast<const FILE_FULL_DIR_INFO*>(position);
            add_entry(folder, *entry, contents);
            if (entry->NextEntryOffset == 0) {
                break;
            }
            position += entry->NextEntryOffset;
        }
    }

    const DWORD code = GetLastError();
    if (code != ERROR_NO_MORE_FILES && code != ERROR_FILE_NOT_FOUND) { // an empty drive
        contents.problem =
            WindowsError(std::format("can't read all of {}", to_display(folder)), code).what();
    }
    return contents;
}

PathInfo look_at(const std::filesystem::path& path)
{
    // This search only finds one entry, because no name can have a * or ? in it.
    WIN32_FIND_DATAW entry{};
    const HANDLE search =
        FindFirstFileExW(path.c_str(), FindExInfoBasic, &entry, FindExSearchNameMatch, nullptr, 0);
    if (search == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        const bool missing = code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND;
        return {missing ? Kind::missing : Kind::file, 0};
    }
    FindClose(search);

    const std::uint64_t size =
        (static_cast<std::uint64_t>(entry.nFileSizeHigh) << 32) | entry.nFileSizeLow;
    if (is_online_only(entry.dwFileAttributes)) {
        return {Kind::left_out, size};
    }
    return {kind_of(entry.dwFileAttributes, entry.dwReserved0, size), size};
}

} // namespace ice::platform
