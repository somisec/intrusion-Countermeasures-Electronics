// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/checked_files_store.h"

#include "ice/platform/clock.h"
#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"
#include "open_file.h"
#include "unique_handle.h"

#include <windows.h>
#include <winioctl.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <format>
#include <fstream>
#include <functional>
#include <iterator>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace ice::platform {
namespace {

constexpr wchar_t start_of_name[] = L"checked-files-";

// Every version of ICE has its own memory, and nobody needs those of old versions. All of
// them together may need this much space.
constexpr std::uintmax_t most_space = 100 * 1024 * 1024;
constexpr std::chrono::days longest_time{30}; // the same as CheckedFiles::longest_time

} // namespace

CheckedFilesStore::CheckedFilesStore(std::filesystem::path folder,
                                     const CheckedFiles::CheckedWith& with)
    : folder_(std::move(folder)), with_(with)
{
    file_ = folder_ /
            (start_of_name + std::filesystem::path(to_hex(with.rules).substr(0, 16)).native());
}

CheckedFiles CheckedFilesStore::load() const
{
    if (GetFileAttributesW(file_.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return CheckedFiles(windows_time());
    }
    std::ifstream input(file_, std::ios::binary);
    if (!input) {
        throw std::runtime_error(std::format("can't open {}", to_display(file_)));
    }
    return CheckedFiles::read(input, with_, windows_time());
}

void CheckedFilesStore::save(CheckedFiles& files) const
{
    CreateDirectoryW(folder_.c_str(), nullptr); // it may exist already

    // The new file only takes the place of the old one when it's complete. Its name is
    // different for every process, because two scans can end at the same time.
    std::filesystem::path unfinished = file_;
    unfinished += std::format(L".{}.new", GetCurrentProcessId());
    DeleteFileW(unfinished.c_str()); // in case ICE crashed here some time ago
    try {
        {
            // With CREATE_NEW, nobody can trick ICE into writing over another file.
            OpenFile output(unfinished, GENERIC_WRITE, 0, CREATE_NEW);
            files.write([&output](std::span<const std::uint8_t> piece) { output.write(piece); },
                        with_);
        }
        if (!MoveFileExW(unfinished.c_str(), file_.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            const DWORD code = GetLastError();
            throw WindowsError(std::format("can't replace {}", to_display(file_)), code);
        }
    } catch (...) {
        DeleteFileW(unfinished.c_str());
        throw;
    }
    remove_old_ones();
}

void CheckedFilesStore::remove_old_ones() const noexcept
{
    try {
        std::vector<std::filesystem::directory_entry> all;
        for (const auto& entry : std::filesystem::directory_iterator(folder_)) {
            if (entry.path().filename().native().starts_with(start_of_name) &&
                entry.path() != file_) {
                all.push_back(entry);
            }
        }
        const auto time = [](const auto& entry) { return entry.last_write_time(); };
        std::ranges::sort(all, std::greater(), time);

        const auto oldest = std::filesystem::file_time_type::clock::now() - longest_time;
        std::uintmax_t space = std::filesystem::file_size(file_);
        for (const std::filesystem::directory_entry& entry : all) {
            space += entry.file_size();
            if (space > most_space || time(entry) < oldest) {
                std::error_code ignored;
                std::filesystem::remove(entry.path(), ignored);
            }
        }
    } catch (const std::exception&) {
        return; // they only take up some space
    }
}

bool is_on_built_in_drive(const std::filesystem::path& path)
{
    // Every drive has a name of its own, such as \\?\Volume{...}\ for C:\. It also works if
    // the drive has no letter. A folder on another PC has no such name.
    const std::filesystem::path long_path = to_long_path(path);
    std::wstring start(long_path.native().size() + 2, L'\0'); // for example C:\ .
    wchar_t name[64]{};
    if (!GetVolumePathNameW(long_path.c_str(), start.data(), static_cast<DWORD>(start.size())) ||
        GetDriveTypeW(start.c_str()) != DRIVE_FIXED ||
        !GetVolumeNameForVolumeMountPointW(start.c_str(), name, std::size(name))) {
        return false;
    }

    // Without the last \, this opens the drive itself. Asking a question doesn't need any
    // rights.
    std::wstring drive = name;
    drive.pop_back();
    const UniqueHandle handle(CreateFileW(drive.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                          nullptr, OPEN_EXISTING, 0, nullptr));
    STORAGE_PROPERTY_QUERY question{};
    question.PropertyId = StorageDeviceProperty;
    question.QueryType = PropertyStandardQuery;
    STORAGE_DEVICE_DESCRIPTOR answer{};
    DWORD size = 0;
    if (!handle.valid() ||
        !DeviceIoControl(handle.get(), IOCTL_STORAGE_QUERY_PROPERTY, &question, sizeof(question),
                         &answer, sizeof(answer), &size, nullptr)) {
        return false;
    }
    switch (answer.BusType) {
    case BusTypeUsb:
    case BusType1394:
    case BusTypeSd:
    case BusTypeiScsi:             // on another PC
    case BusTypeFileBackedVirtual: // a file with a whole drive in it
        return false;
    default:
        return answer.RemovableMedia == FALSE;
    }
}

} // namespace ice::platform
