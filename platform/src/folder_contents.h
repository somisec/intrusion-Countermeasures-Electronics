// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace ice::platform {

// What is in a folder, but not what is in the folders below it. Links to other places
// are left out, and so are files that exist only in the cloud, for example in OneDrive.
struct FolderContents {
    struct Item {
        std::filesystem::path path;
        std::uint64_t size = 0;
        // When it was last written to, or got its name or its place here. Windows counts
        // this in steps of 100 nanoseconds since the year 1601. For a folder, a change
        // of its contents doesn't count, and this can be 0.
        std::uint64_t changed = 0;
    };

    std::vector<Item> files;
    std::vector<Item> folders;
    std::uint64_t online_only_files = 0;
    std::string problem; // why something is missing here, or empty if it's complete
};

[[nodiscard]] FolderContents read_folder(const std::filesystem::path& folder);

// What a path leads to, with the same rules as above.
struct PathInfo {
    enum class Kind { missing, left_out, folder, file };

    Kind kind = Kind::missing;
    std::uint64_t size = 0;
};

// If Windows doesn't want to tell, the answer is "file". Opening it will show why.
[[nodiscard]] PathInfo look_at(const std::filesystem::path& path);

} // namespace ice::platform
