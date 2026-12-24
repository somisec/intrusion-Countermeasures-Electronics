// SPDX-License-Identifier: GPL-3.0-or-later
#include "open_file.h"

#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"

#include <format>

namespace ice::platform {

OpenFile::OpenFile(const std::filesystem::path& path, DWORD access, DWORD sharing, DWORD how)
    : path_(path), handle_(CreateFileW(path.c_str(), access, sharing, nullptr, how,
                                       FILE_FLAG_SEQUENTIAL_SCAN, nullptr))
{
    if (!handle_.valid()) {
        fail("open");
    }
}

void OpenFile::fail(std::string_view action) const
{
    // Ask for the code first: the next Windows call may overwrite it.
    const DWORD code = GetLastError();
    throw WindowsError(std::format("can't {} {}", action, to_display(path_)), code);
}

std::size_t OpenFile::read(std::span<std::uint8_t> buffer)
{
    DWORD count = 0;
    if (!ReadFile(handle_.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &count,
                  nullptr)) {
        fail("read");
    }
    return count;
}

void OpenFile::write(std::span<const std::uint8_t> data)
{
    // Windows either writes everything or reports an error, such as a full disk.
    DWORD count = 0;
    if (!WriteFile(handle_.get(), data.data(), static_cast<DWORD>(data.size()), &count, nullptr)) {
        fail("write");
    }
}

void OpenFile::go_to(std::uint64_t offset)
{
    LARGE_INTEGER place{};
    place.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle_.get(), place, nullptr, FILE_BEGIN)) {
        fail("read");
    }
}

void OpenFile::flush()
{
    if (!FlushFileBuffers(handle_.get())) {
        fail("write");
    }
}

std::uint64_t OpenFile::size() const
{
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle_.get(), &size)) {
        fail("read");
    }
    return static_cast<std::uint64_t>(size.QuadPart);
}

FILE_BASIC_INFO OpenFile::times_and_attributes() const
{
    FILE_BASIC_INFO info{};
    if (!GetFileInformationByHandleEx(handle_.get(), FileBasicInfo, &info, sizeof(info))) {
        fail("read");
    }
    return info;
}

void OpenFile::set_times_and_attributes(FILE_BASIC_INFO info)
{
    if (!SetFileInformationByHandle(handle_.get(), FileBasicInfo, &info, sizeof(info))) {
        fail("write");
    }
}

std::wstring OpenFile::final_path() const
{
    // The first call only asks how long the path is.
    const DWORD size = GetFinalPathNameByHandleW(handle_.get(), nullptr, 0, VOLUME_NAME_DOS);
    std::wstring path(size, L'\0');
    const DWORD length =
        GetFinalPathNameByHandleW(handle_.get(), path.data(), size, VOLUME_NAME_DOS);
    if (length == 0 || length >= size) {
        fail("find the real place of");
    }
    path.resize(length);
    return path;
}

void OpenFile::remove()
{
    if (!try_remove()) {
        fail("remove");
    }
}

bool OpenFile::try_remove() noexcept
{
    // The name is free again right away, and read-only files work too.
    FILE_DISPOSITION_INFO_EX at_once{FILE_DISPOSITION_FLAG_DELETE |
                                     FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
                                     FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE};
    if (SetFileInformationByHandle(handle_.get(), FileDispositionInfoEx, &at_once,
                                   sizeof(at_once))) {
        return true;
    }

    // USB sticks often have a simpler file system that only knows the old way. That
    // refuses to delete read-only files, so this takes the mark away first.
    const UniqueHandle attributes(
        ReOpenFile(handle_.get(), FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0));
    FILE_BASIC_INFO info{};
    GetFileInformationByHandleEx(attributes.get(), FileBasicInfo, &info, sizeof(info));
    const bool read_only = (info.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    const auto set_attributes = [&attributes](DWORD value) {
        FILE_BASIC_INFO change{}; // 0 means "leave this one as it is"
        change.FileAttributes = value;
        SetFileInformationByHandle(attributes.get(), FileBasicInfo, &change, sizeof(change));
    };
    if (read_only) {
        set_attributes(FILE_ATTRIBUTE_NORMAL);
    }
    FILE_DISPOSITION_INFO old_way{TRUE};
    if (SetFileInformationByHandle(handle_.get(), FileDispositionInfo, &old_way, sizeof(old_way))) {
        return true;
    }
    if (read_only) {
        set_attributes(info.FileAttributes);
    }
    return false;
}

OpenFile open_for_reading(const std::filesystem::path& path)
{
    return {path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            OPEN_EXISTING};
}

} // namespace ice::platform
