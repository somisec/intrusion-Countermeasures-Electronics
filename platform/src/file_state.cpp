// SPDX-License-Identifier: GPL-3.0-or-later
#include "file_state.h"

#include "ice/byte_io.h"
#include "ice/platform/checked_files_store.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/windows_error.h"
#include "unique_handle.h"

#include <winioctl.h>

#include <algorithm>
#include <cstddef>
#include <span>

namespace ice::platform {
namespace {

// The journal in which Windows counts the changes on a drive. If an administrator removes it
// and makes a new one, that has another number.
std::optional<std::uint64_t> journal_of(HANDLE file)
{
    USN_JOURNAL_DATA_V0 journal{};
    DWORD size = 0;
    if (!DeviceIoControl(file, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &journal, sizeof(journal),
                         &size, nullptr)) {
        return std::nullopt;
    }
    return journal.UsnJournalID;
}

// The number of the last change. It's 0 if nothing has happened to the file for as long as the
// journal exists.
std::optional<std::uint64_t> last_change(HANDLE file)
{
    READ_FILE_USN_DATA versions{2, 3};
    // The answer ends with the name of the file, which can have 255 characters.
    alignas(std::uint64_t) std::byte answer[1024];
    DWORD size = 0;
    if (!DeviceIoControl(file, FSCTL_READ_FILE_USN_DATA, &versions, sizeof(versions), answer,
                         sizeof(answer), &size, nullptr) ||
        size < sizeof(USN_RECORD_V2)) {
        return std::nullopt;
    }
    // There are two versions of this answer. The second one has room for longer file numbers.
    const auto* const record = reinterpret_cast<const USN_RECORD_V2*>(answer);
    if (record->MajorVersion == 2) {
        return static_cast<std::uint64_t>(record->Usn);
    }
    if (record->MajorVersion == 3 && size >= sizeof(USN_RECORD_V3)) {
        return static_cast<std::uint64_t>(reinterpret_cast<const USN_RECORD_V3*>(answer)->Usn);
    }
    return std::nullopt;
}

// This also works with a folder. Nobody can read the contents through it.
UniqueHandle open_for_questions(const std::filesystem::path& path)
{
    return UniqueHandle(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
}

std::optional<FileMark> mark_of(HANDLE file)
{
    const std::optional<std::uint64_t> journal = journal_of(file);
    const std::optional<std::uint64_t> change = last_change(file);
    FILE_ID_INFO id{};
    FILE_BASIC_INFO basic{};
    FILE_STANDARD_INFO standard{};
    if (!journal || !change || !GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id)) ||
        !GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic)) ||
        !GetFileInformationByHandleEx(file, FileStandardInfo, &standard, sizeof(standard))) {
        return std::nullopt;
    }

    // Another operating system on the same PC doesn't count its changes for Windows. That's
    // what the size and the times are for.
    ByteWriter state;
    state.number64(id.VolumeSerialNumber);
    state.bytes(id.FileId.Identifier);
    state.number64(*journal);
    state.number64(*change);
    state.number64(static_cast<std::uint64_t>(standard.EndOfFile.QuadPart));
    state.number64(static_cast<std::uint64_t>(basic.LastWriteTime.QuadPart));
    state.number64(static_cast<std::uint64_t>(basic.ChangeTime.QuadPart));

    const Sha256Digest hash = hash_bytes(state.result());
    FileMark mark;
    std::copy_n(hash.begin(), mark.size(), mark.begin());
    return mark;
}

} // namespace

std::optional<FileMark> mark_of(const OpenFile& file)
{
    return mark_of(file.handle());
}

std::optional<FileMark> mark_of(const std::filesystem::path& path)
{
    const UniqueHandle file = open_for_questions(path);
    return file.valid() ? mark_of(file.get()) : std::nullopt;
}

bool drive_counts_changes(const std::filesystem::path& path)
{
    const UniqueHandle file = open_for_questions(path);
    return file.valid() && journal_of(file.get()).has_value();
}

bool can_somebody_write(const OpenFile& file)
{
    // Windows only opens a file without FILE_SHARE_WRITE if nobody can write to it.
    const UniqueHandle alone(
        ReOpenFile(file.handle(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0));
    return !alone.valid();
}

FileNumber number_of(const OpenFile& file)
{
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file.handle(), &info)) {
        const DWORD code = GetLastError();
        throw WindowsError("can't find out which file this is", code);
    }
    return {info.dwVolumeSerialNumber,
            static_cast<std::uint64_t>(info.nFileIndexHigh) << 32 | info.nFileIndexLow};
}

} // namespace ice::platform
