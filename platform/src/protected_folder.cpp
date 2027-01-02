// SPDX-License-Identifier: GPL-3.0-or-later
#include "protected_folder.h"

#include "known_folder.h"
#include "open_file.h"

#include <windows.h>

#include <algorithm>
#include <format>
#include <string>
#include <system_error>

namespace ice::platform {
namespace {

// Nobody can delete a file while a program runs it. Then Windows does that with the next restart.
// By then, somebody could have put a new file there, so the old one must not wait under its real
// name.
void delete_now_or_later(const std::filesystem::path& path)
{
    constexpr std::wstring_view waits = L"old-";
    if (DeleteFileW(path.c_str()) || path.filename().native().starts_with(waits)) {
        return;
    }
    const std::filesystem::path new_name =
        path.parent_path() /
        std::format(L"{}{}-{}", waits, GetTickCount64(), path.filename().native());
    if (MoveFileExW(path.c_str(), new_name.c_str(), 0)) {
        MoveFileExW(new_name.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

} // namespace

std::filesystem::path protected_folder()
{
    return known_folder(FOLDERID_ProgramFiles) / L"ICE antivirus";
}

std::vector<std::uint8_t> contents_of(const std::filesystem::path& file)
{
    OpenFile open = open_for_reading(file);
    std::vector<std::uint8_t> contents(static_cast<std::size_t>(open.size()));
    contents.resize(open.read(contents));
    return contents;
}

void write_to_protected_folder(const std::filesystem::path& name,
                               std::span<const std::uint8_t> contents)
{
    std::error_code error; // if there is no folder, the next step says so
    std::filesystem::create_directories(protected_folder(), error);
    OpenFile file(protected_folder() / name, GENERIC_WRITE, 0, CREATE_ALWAYS);
    file.write(contents);
    file.flush();
}

void delete_from_protected_folder(std::wstring_view part_of_name,
                                  std::span<const std::filesystem::path> except)
{
    std::vector<std::filesystem::path> files;
    std::error_code error;
    for (std::filesystem::directory_iterator i(protected_folder(), error), end; !error && i != end;
         i.increment(error)) {
        if (i->path().filename().native().find(part_of_name) != std::wstring::npos &&
            std::ranges::find(except, i->path()) == except.end()) {
            files.push_back(i->path());
        }
    }
    for (const std::filesystem::path& file : files) {
        delete_now_or_later(file);
    }
    // This only works if there is nothing left in it. With a file that waits for the restart, the
    // folder has to do that as well. Windows leaves it there if there is a new file by then.
    if (!RemoveDirectoryW(protected_folder().c_str()) && !files.empty() && except.empty()) {
        MoveFileExW(protected_folder().c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

} // namespace ice::platform
