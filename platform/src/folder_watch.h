// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "unique_handle.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ice::platform {

// Tells what changes in a folder and in everything below it.
//
// Windows collects the changes in a buffer until somebody asks for them. If too many
// of them happen at once, it throws them all away and only says that some are missing.
class FolderWatch {
public:
    struct Change {
        std::filesystem::path path;
        // It turned up in this place or under this name. Without this, a file or a
        // folder that was there before has other contents or attributes now.
        bool appeared = false;
    };

    struct News {
        std::vector<Change> changes;
        bool lost_some = false;
        // All of this happened after this time, and so did the lost changes. It's in
        // Windows' own unit: steps of 100 nanoseconds since the year 1601.
        std::uint64_t after = 0;

        [[nodiscard]] bool empty() const noexcept { return changes.empty() && !lost_some; }

        // Puts later news behind these.
        void add(News&& later);
    };

    // Changes count from here on. While this object exists, nobody can delete the
    // folder or give it another name, because the paths would be wrong after that.
    // Throws WindowsError if the folder can't be opened.
    FolderWatch(const std::filesystem::path& folder, std::size_t buffer_size);
    ~FolderWatch();

    // Windows writes into this object, so it has to stay where it is.
    FolderWatch(const FolderWatch&) = delete;
    FolderWatch& operator=(const FolderWatch&) = delete;

    // Waits until something happens. Gives nothing as soon as the event `stop` is set.
    // Throws WindowsError if the folder can't be watched anymore, for example because
    // somebody unplugged the drive.
    [[nodiscard]] std::optional<News> wait(HANDLE stop);

    [[nodiscard]] const std::filesystem::path& folder() const noexcept { return folder_; }

private:
    void ask_for_changes();
    void read_changes(std::size_t size, News& news) const;
    void read_change(std::wstring_view name, DWORD action, News& news) const;

    std::filesystem::path folder_;
    UniqueHandle handle_;
    UniqueHandle ready_; // an event that Windows sets
    // Windows fills one buffer while this class reads the other one.
    std::vector<DWORD> being_filled_;
    std::vector<DWORD> being_read_;
    OVERLAPPED request_{};
    bool asked_ = false;
    std::uint64_t asked_at_ = 0;
    std::uint64_t asked_before_ = 0;
};

} // namespace ice::platform
