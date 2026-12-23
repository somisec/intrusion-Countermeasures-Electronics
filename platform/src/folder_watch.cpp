// SPDX-License-Identifier: GPL-3.0-or-later
#include "folder_watch.h"

#include "ice/platform/clock.h"
#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <iterator>
#include <new>
#include <span>
#include <utility>

namespace ice::platform {
namespace {

// The last one is for OneDrive: a file that gets downloaded keeps its old date, and
// only its attributes change.
constexpr DWORD interesting_changes = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                                      FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE |
                                      FILE_NOTIFY_CHANGE_ATTRIBUTES;

[[noreturn]] void fail(const std::filesystem::path& folder, DWORD code)
{
    throw WindowsError(std::format("can't watch {}", to_display(folder)), code);
}

UniqueHandle open_folder(const std::filesystem::path& folder)
{
    UniqueHandle handle(CreateFileW(folder.c_str(), FILE_LIST_DIRECTORY,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr));
    if (!handle.valid()) {
        fail(folder, GetLastError());
    }
    return handle;
}

} // namespace

FolderWatch::FolderWatch(const std::filesystem::path& folder, std::size_t buffer_size)
    : folder_(to_long_path(folder)), handle_(open_folder(folder_)),
      ready_(CreateEventW(nullptr, TRUE, FALSE, nullptr)),
      being_filled_(buffer_size / sizeof(DWORD)), being_read_(being_filled_.size())
{
    ask_for_changes();
    asked_before_ = asked_at_;
}

FolderWatch::~FolderWatch()
{
    if (asked_) {
        // Windows may only lose the buffer when it's done with it.
        CancelIoEx(handle_.get(), &request_);
        DWORD size = 0;
        GetOverlappedResult(handle_.get(), &request_, &size, TRUE);
    }
}

std::optional<FolderWatch::News> FolderWatch::wait(HANDLE stop)
{
    const std::array<HANDLE, 2> events{stop, ready_.get()};
    const DWORD event =
        WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE, INFINITE);
    if (event == WAIT_OBJECT_0) {
        return std::nullopt;
    }
    if (event == WAIT_FAILED) {
        fail(folder_, GetLastError());
    }

    DWORD size = 0;
    asked_ = false;
    if (!GetOverlappedResult(handle_.get(), &request_, &size, FALSE)) {
        const DWORD code = GetLastError();
        if (code != ERROR_NOTIFY_ENUM_DIR) { // another way to say that some are missing
            fail(folder_, code);
        }
        size = 0;
    }

    // The next changes shouldn't have to wait until these are read.
    News news;
    news.after = std::exchange(asked_before_, asked_at_);
    being_filled_.swap(being_read_);
    ask_for_changes();
    try {
        read_changes(size, news);
    } catch (const std::bad_alloc&) {
        news.lost_some = true; // maybe there is enough memory again later
    }
    return news;
}

void FolderWatch::News::add(News&& later)
{
    lost_some = lost_some || later.lost_some;
    try {
        changes.insert(changes.end(), std::make_move_iterator(later.changes.begin()),
                       std::make_move_iterator(later.changes.end()));
    } catch (const std::bad_alloc&) {
        lost_some = true;
    }
}

void FolderWatch::read_changes(std::size_t size, News& news) const
{
    // The folder can be on another computer, so this checks every number first.
    constexpr std::size_t before_the_name = offsetof(FILE_NOTIFY_INFORMATION, FileName);
    std::span<const std::byte> left = std::as_bytes(std::span(being_read_));
    left = left.first(std::min(size, left.size()));
    while (left.size() >= before_the_name) {
        FILE_NOTIFY_INFORMATION change{};
        std::memcpy(&change, left.data(), before_the_name);
        if (change.FileNameLength > left.size() - before_the_name) {
            break;
        }
        std::wstring name(change.FileNameLength / sizeof(wchar_t), L'\0');
        std::memcpy(name.data(), left.data() + before_the_name, name.size() * sizeof(wchar_t));
        read_change(name, change.Action, news);

        if (change.NextEntryOffset == 0) {
            return; // that was the last one
        }
        if (change.NextEntryOffset > left.size()) {
            break;
        }
        left = left.subspan(change.NextEntryOffset);
    }
    news.lost_some = true; // Windows didn't give any, or something is wrong with them
}

void FolderWatch::ask_for_changes()
{
    asked_at_ = windows_time();
    request_ = {};
    request_.hEvent = ready_.get();
    if (!ReadDirectoryChangesW(handle_.get(), being_filled_.data(),
                               static_cast<DWORD>(being_filled_.size() * sizeof(DWORD)), TRUE,
                               interesting_changes, nullptr, &request_, nullptr)) {
        fail(folder_, GetLastError());
    }
    asked_ = true;
}

void FolderWatch::read_change(std::wstring_view name, DWORD action, News& news) const
{
    const bool appeared = action == FILE_ACTION_ADDED || action == FILE_ACTION_RENAMED_NEW_NAME;
    if (!appeared && action != FILE_ACTION_MODIFIED) {
        return; // it's gone, or this is its old name
    }
    std::wstring path = folder_.wstring();
    if (!path.ends_with(L'\\')) {
        path += L'\\';
    }
    path += name;
    news.changes.push_back({std::move(path), appeared});
}

} // namespace ice::platform
