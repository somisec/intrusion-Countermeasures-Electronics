// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/quarantine.h"

#include "ice/byte_io.h"
#include "ice/platform/file_walk.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"
#include "open_file.h"
#include "sha256_stream.h"

#include <windows.h>
// These only work after windows.h.
#include <bcrypt.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace ice::platform {
namespace {

// Files are copied in blocks of this size, so a huge file doesn't fill the memory.
constexpr std::size_t block_size = 1024 * 1024;

constexpr std::wstring_view extension = L".quarantine";

// ICE always stores complete paths, and they all start like this.
constexpr std::wstring_view complete_path = LR"(\\?\)";

// Where Windows hides its note about a downloaded file.
constexpr std::wstring_view note_place = L":Zone.Identifier";
constexpr std::string_view from_the_internet = "[ZoneTransfer]\r\nZoneId=3\r\n";
constexpr std::size_t longest_note = 64 * 1024;

std::string read_download_note(const std::filesystem::path& file)
{
    try {
        OpenFile note(file.wstring() + std::wstring(note_place), GENERIC_READ,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING);
        std::vector<std::uint8_t> bytes(longest_note + 1);
        const std::size_t count = note.read(bytes);
        if (count <= longest_note) {
            return {bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(count)};
        }
    } catch (const WindowsError& error) {
        if (error.code() == ERROR_FILE_NOT_FOUND || error.code() == ERROR_INVALID_NAME) {
            return {}; // no note, or a disk that can't store one
        }
    }
    // There is a note, but ICE can't keep it as it is. Better too careful.
    return std::string(from_the_internet);
}

void write_download_note(const std::filesystem::path& file, std::string_view text)
{
    if (text.empty()) {
        return;
    }
    try {
        // The note belongs to a file that ICE still has open, so both have to
        // allow sharing. Otherwise Windows refuses the second one.
        const std::vector<std::uint8_t> bytes(text.begin(), text.end());
        OpenFile(file.wstring() + std::wstring(note_place), GENERIC_WRITE,
                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, CREATE_ALWAYS)
            .write(bytes);
    } catch (const WindowsError& error) {
        // Some USB sticks can't store notes, and then getting the file back
        // matters more. Any other error counts: a lost note makes a file look
        // safer than it is.
        if (error.code() != ERROR_INVALID_NAME) {
            throw;
        }
    }
}

enum class Direction { into_quarantine, out_of_quarantine };

// Reads the rest of `from`, writes it to `to` if there is one, and gives the
// hash of the original contents.
Sha256Digest transfer(OpenFile& from, OpenFile* to, const ScrambleKey& key, Direction direction)
{
    std::vector<std::uint8_t> block(block_size);
    Sha256Stream sha256;
    std::uint64_t position = 0;

    while (const std::size_t count = from.read(block)) {
        const std::span<std::uint8_t> data = std::span(block).first(count);
        if (direction == Direction::into_quarantine) {
            sha256.update(data);
            scramble(data, key, position);
        } else {
            scramble(data, key, position);
            sha256.update(data);
        }
        if (to != nullptr) {
            to->write(data);
        }
        position += count;
    }
    return sha256.finish();
}

// Reads what comes before the contents, and checks that the rest is complete.
QuarantineRecord read_beginning(OpenFile& stored)
{
    std::array<std::uint8_t, start_size> start{};
    const std::size_t start_count = stored.read(start);
    const std::size_t record_size = read_record_size(std::span(start).first(start_count));

    std::vector<std::uint8_t> bytes(record_size);
    const std::size_t count = stored.read(bytes);
    QuarantineRecord record = read_record(std::span(bytes).first(count));

    if (stored.size() - start_size - record_size != record.size) {
        throw DamagedData("part of the contents is missing");
    }
    if (!std::wstring(record.original_path.begin(), record.original_path.end())
             .starts_with(complete_path)) {
        throw DamagedData("the place where it came from is missing");
    }
    return record;
}

// Until ICE can check who made a file (stage 3), it leaves Windows' own folder
// alone. One wrong hash on a list could otherwise break Windows.
void refuse_windows_files(const OpenFile& file, const std::filesystem::path& path)
{
    std::array<wchar_t, MAX_PATH> folder{};
    const UINT length = GetSystemWindowsDirectoryW(folder.data(), static_cast<UINT>(folder.size()));
    const std::wstring windows =
        std::wstring(complete_path) + std::wstring(folder.data(), length) + L'\\';

    // Ask for the real place, so a link from another folder can't get around this.
    const std::wstring real = file.final_path();
    const int size = static_cast<int>(windows.size());
    if (length == 0 ||
        (real.size() >= windows.size() &&
         CompareStringOrdinal(real.data(), size, windows.data(), size, TRUE) == CSTR_EQUAL)) {
        throw std::runtime_error(std::format("{} is part of the Windows folder. ICE doesn't move "
                                             "files from there yet, because a mistake could break "
                                             "Windows",
                                             to_display(path)));
    }
}

std::uint64_t time_now()
{
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return (static_cast<std::uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
}

void make_folder(const std::filesystem::path& folder)
{
    CreateDirectoryW(folder.parent_path().c_str(), nullptr); // both may exist already
    CreateDirectoryW(folder.c_str(), nullptr);

    const DWORD attributes = GetFileAttributesW(folder.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD code = GetLastError();
        throw WindowsError(std::format("can't make the folder {}", to_display(folder)), code);
    }
}

std::filesystem::path stored_path(const std::filesystem::path& folder, unsigned number)
{
    return folder / (std::to_wstring(number) + std::wstring(extension));
}

// Makes an empty file in the quarantine folder, and gives its number too.
std::pair<unsigned, OpenFile> make_stored_file(const std::filesystem::path& folder, unsigned number)
{
    while (true) {
        try {
            return {number, OpenFile(stored_path(folder, number),
                                     GENERIC_READ | GENERIC_WRITE | DELETE, 0, CREATE_NEW)};
        } catch (const WindowsError& error) {
            if (error.code() != ERROR_FILE_EXISTS) {
                throw;
            }
            ++number; // another ICE was faster, so try the next one
        }
    }
}

OpenFile open_for_moving(const std::filesystem::path& path)
{
    try {
        return OpenFile(path, GENERIC_READ | DELETE, FILE_SHARE_READ, OPEN_EXISTING);
    } catch (const WindowsError& error) {
        if (error.code() == ERROR_SHARING_VIOLATION) {
            throw std::runtime_error(std::format(
                "{} is in use. Close the program that uses it, and try again", to_display(path)));
        }
        throw;
    }
}

// Makes the file that is going back. CREATE_NEW fails if the name is taken, so
// this can't overwrite anything.
OpenFile make_restored_file(const std::filesystem::path& path)
{
    try {
        return OpenFile(path, GENERIC_READ | GENERIC_WRITE | DELETE, 0, CREATE_NEW);
    } catch (const WindowsError& error) {
        if (error.code() == ERROR_FILE_EXISTS || error.code() == ERROR_ALREADY_EXISTS) {
            throw std::runtime_error(
                std::format("there already is a file called {}. Move or rename it, and try again",
                            to_display(path)));
        }
        if (error.code() == ERROR_PATH_NOT_FOUND) {
            throw std::runtime_error(
                std::format("the folder {} is gone. Make it again, and try again",
                            to_display(path.parent_path())));
        }
        throw;
    }
}

} // namespace

Quarantine::Quarantine(const std::filesystem::path& folder) : folder_(to_long_path(folder)) {}

std::vector<unsigned> Quarantine::numbers() const
{
    std::vector<unsigned> found;
    if (GetFileAttributesW(folder_.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return found; // nothing was ever put in quarantine
    }

    FileWalker files(folder_);
    while (const auto file = files.next()) {
        const std::wstring name = file->path.filename().wstring();
        if (!name.ends_with(extension)) {
            continue;
        }
        const std::string text = to_utf8(name.substr(0, name.size() - extension.size()));
        const char* const end = text.data() + text.size();

        unsigned number = 0;
        const auto [stopped_at, error] = std::from_chars(text.data(), end, number);
        if (error == std::errc{} && stopped_at == end) {
            found.push_back(number);
        }
    }
    std::sort(found.begin(), found.end());
    return found;
}

unsigned Quarantine::add(const std::filesystem::path& path, const Sha256Digest& expected,
                         std::string_view reason)
{
    const std::filesystem::path full_path = to_long_path(path);

    // From here on, other programs can read the file, but they can't change,
    // rename or replace it. So the file ICE checks is also the one it removes.
    OpenFile original = open_for_moving(full_path);
    refuse_windows_files(original, full_path);

    const FILE_BASIC_INFO info = original.times_and_attributes();
    const std::wstring path_text = full_path.wstring();

    QuarantineRecord record;
    record.original_path.assign(path_text.begin(), path_text.end());
    record.sha256 = expected;
    record.size = original.size();
    record.reason = reason;
    record.moved_at = time_now();
    record.created_at = static_cast<std::uint64_t>(info.CreationTime.QuadPart);
    record.changed_at = static_cast<std::uint64_t>(info.LastWriteTime.QuadPart);
    record.attributes = info.FileAttributes;
    record.download_note = read_download_note(full_path);
    check_cng(BCryptGenRandom(nullptr, record.key.data(), static_cast<ULONG>(record.key.size()),
                              BCRYPT_USE_SYSTEM_PREFERRED_RNG),
              "BCryptGenRandom");

    make_folder(folder_);
    const std::vector<unsigned> taken = numbers();
    auto [number, stored] = make_stored_file(folder_, taken.empty() ? 1 : taken.back() + 1);
    try {
        stored.write(to_bytes(record));
        if (transfer(original, &stored, record.key, Direction::into_quarantine) != expected) {
            throw std::runtime_error(std::format(
                "{} has changed since the scan. Scan it again first", to_display(full_path)));
        }
        stored.flush();

        // The original only goes away when the copy has been read back.
        stored.go_to_start();
        const QuarantineRecord read_back = read_beginning(stored);
        if (transfer(stored, nullptr, read_back.key, Direction::out_of_quarantine) != expected) {
            throw std::runtime_error("the copy in quarantine doesn't match the original");
        }
        if (!original.try_remove()) {
            throw std::runtime_error(std::format("Windows doesn't let go of {}. If it is a program "
                                                 "that is running, close it and try again",
                                                 to_display(full_path)));
        }
    } catch (...) {
        stored.try_remove();
        throw;
    }
    return number;
}

std::vector<QuarantinedFile> Quarantine::list() const
{
    std::vector<QuarantinedFile> files;
    for (const unsigned number : numbers()) {
        QuarantinedFile file;
        file.number = number;
        try {
            OpenFile stored(stored_path(folder_, number), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_DELETE, OPEN_EXISTING);
            file.record = read_beginning(stored);
        } catch (const std::exception& error) {
            file.problem = error.what();
        }
        files.push_back(std::move(file));
    }
    return files;
}

std::filesystem::path Quarantine::restore(unsigned number)
{
    const std::filesystem::path place = stored_path(folder_, number);
    if (GetFileAttributesW(place.c_str()) == INVALID_FILE_ATTRIBUTES) {
        throw std::runtime_error(std::format("there is no number {} in quarantine", number));
    }
    OpenFile stored(place, GENERIC_READ | DELETE, 0, OPEN_EXISTING);
    const QuarantineRecord record = read_beginning(stored);
    const std::filesystem::path original =
        std::wstring(record.original_path.begin(), record.original_path.end());

    OpenFile restored = make_restored_file(original);
    try {
        if (transfer(stored, &restored, record.key, Direction::out_of_quarantine) !=
            record.sha256) {
            throw DamagedData(
                std::format("number {} in quarantine is damaged, so it wasn't put back", number));
        }
        write_download_note(original, record.download_note);

        FILE_BASIC_INFO info{}; // 0 means "leave this one as it is"
        info.CreationTime.QuadPart = static_cast<LONGLONG>(record.created_at);
        info.LastWriteTime.QuadPart = static_cast<LONGLONG>(record.changed_at);
        info.FileAttributes = record.attributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                                                   FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE);
        if (info.FileAttributes == 0) {
            info.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        }
        restored.set_times_and_attributes(info);
        restored.flush();
    } catch (...) {
        restored.try_remove();
        throw;
    }

    // If this fails, the file is in both places, and nothing is lost.
    stored.try_remove();
    return original;
}

std::filesystem::path default_quarantine_folder()
{
    PWSTR text = nullptr;
    const HRESULT result =
        SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DEFAULT, nullptr, &text);
    const std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> owner(text, &CoTaskMemFree);
    if (FAILED(result)) {
        throw std::runtime_error("Windows can't tell where your app data folder is");
    }
    return std::filesystem::path(text) / L"ICE" / L"Quarantine";
}

} // namespace ice::platform
