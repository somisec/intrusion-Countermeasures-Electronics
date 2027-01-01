// SPDX-License-Identifier: GPL-3.0-or-later
#include "file_finder.h"

#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"
#include "registry_key.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cwctype>

namespace ice::platform {
namespace {

// If a name has no ending, Windows tries these. The last one is for libraries.
constexpr std::array<std::wstring_view, 6> endings{L"",     L".exe", L".com",
                                                   L".bat", L".cmd", L".dll"};

std::filesystem::path windows_folder()
{
    std::wstring folder(MAX_PATH, L'\0');
    const UINT length = GetSystemWindowsDirectoryW(folder.data(), MAX_PATH);
    folder.resize(length < MAX_PATH ? length : 0);
    return folder;
}

std::wstring environment_variable(const std::wstring& name)
{
    std::wstring value(GetEnvironmentVariableW(name.c_str(), nullptr, 0), L'\0');
    const DWORD length =
        GetEnvironmentVariableW(name.c_str(), value.data(), static_cast<DWORD>(value.size()));
    value.resize(length < value.size() ? length : 0);
    return value;
}

// Whether a path starts with a drive or with another computer. Otherwise, it's seen from a folder.
bool has_its_own_start(std::wstring_view path)
{
    return (path.size() >= 2 && path[1] == L':') || path.starts_with(LR"(\\)") ||
           path.starts_with(L"//");
}

// Gives nothing if it isn't a file on this PC.
std::optional<std::filesystem::path> existing_file(const std::filesystem::path& path)
{
    try {
        const std::filesystem::path full = to_long_path(path);
        if (is_on_this_pc(full)) {
            const DWORD attributes = GetFileAttributesW(full.c_str());
            if (attributes != INVALID_FILE_ATTRIBUTES &&
                (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                return full;
            }
        }
    } catch (const WindowsError&) {
        // This can't be a path.
    }
    return std::nullopt;
}

void add(std::vector<std::filesystem::path>& files, std::optional<std::filesystem::path> file)
{
    const auto is_same = [&file](const std::filesystem::path& other) {
        return CompareStringOrdinal(other.c_str(), -1, file->c_str(), -1, TRUE) == CSTR_EQUAL;
    };
    if (file && std::ranges::none_of(files, is_same)) {
        files.push_back(std::move(*file));
    }
}

} // namespace

std::wstring in_small_letters(std::wstring_view text)
{
    std::wstring result(text);
    std::ranges::transform(result, result.begin(), [](wchar_t c) { return std::towlower(c); });
    return result;
}

bool is_on_this_pc(const std::filesystem::path& path)
{
    std::wstring_view text = path.native();
    if (text.starts_with(LR"(\\?\)")) {
        text.remove_prefix(4);
    }
    if (text.size() < 3 || !std::iswalpha(text[0]) || text[1] != L':' || text[2] != L'\\') {
        return false; // such as \\server\folder
    }
    const UINT type = GetDriveTypeW(std::wstring(text.substr(0, 3)).c_str());
    return type != DRIVE_REMOTE && type != DRIVE_NO_ROOT_DIR && type != DRIVE_UNKNOWN;
}

FileFinder::FileFinder(const std::filesystem::path& profile) : windows_(windows_folder())
{
    const std::filesystem::path system = windows_ / L"System32";
    const std::filesystem::path home =
        profile.empty() ? system / L"config\\systemprofile" : profile;
    const std::filesystem::path temp =
        profile.empty() ? windows_ / L"Temp" : home / L"AppData\\Local\\Temp";
    const std::wstring drive = windows_.root_name();
    variables_ = {
        {L"windir", windows_},
        {L"systemroot", windows_},
        {L"systemdrive", drive},
        {L"comspec", system / L"cmd.exe"},
        {L"userprofile", home},
        {L"homedrive", home.root_name()},
        {L"homepath", home.root_directory() / home.relative_path()},
        {L"username", home.filename()},
        {L"appdata", home / L"AppData\\Roaming"},
        {L"localappdata", home / L"AppData\\Local"},
        {L"temp", temp},
        {L"tmp", temp},
    };
    search_path_ = {system, windows_, system / L"wbem", system / L"WindowsPowerShell\\v1.0"};
    const std::wstring path = environment_variable(L"PATH");
    for (std::size_t start = 0; start < path.size();) {
        const std::size_t end = std::min(path.find(L';', start), path.size());
        if (end > start) {
            search_path_.emplace_back(path.substr(start, end - start));
        }
        start = end + 1;
    }
    search_path_.push_back(windows_ / L"SysWOW64"); // for old programs with 32 bits
}

std::wstring FileFinder::expand(std::wstring_view text) const
{
    std::wstring result;
    const auto add_value = [this, &result](std::wstring_view name) {
        const auto known = variables_.find(in_small_letters(name));
        const std::wstring value =
            known != variables_.end() ? known->second : environment_variable(std::wstring(name));
        result += value;
        return !value.empty();
    };

    // PowerShell writes $env:TEMP instead of %TEMP%.
    constexpr std::wstring_view powershell = L"$env:";
    if (in_small_letters(text.substr(0, powershell.size())) == powershell) {
        const std::size_t end = std::min(text.find(L'\\'), text.size());
        if (add_value(text.substr(powershell.size(), end - powershell.size()))) {
            text.remove_prefix(end);
        }
    }
    while (!text.empty()) {
        const std::size_t start = std::min(text.find(L'%'), text.size());
        result += text.substr(0, start);
        text.remove_prefix(start);
        if (text.empty()) {
            break;
        }
        const std::size_t end = text.find(L'%', 1);
        if (end != std::wstring_view::npos && add_value(text.substr(1, end - 1))) {
            text.remove_prefix(end + 1);
        } else {
            result += L'%'; // it's only a sign
            text.remove_prefix(1);
        }
    }
    return result;
}

// The core of Windows has other ways to write a path, and some of them also work for programs.
std::wstring FileFinder::with_normal_start(std::wstring path) const
{
    for (const std::wstring_view start : {LR"(\??\)", LR"(\\?\)", LR"(\\.\)"}) {
        if (path.starts_with(start) && path.find(L':') == start.size() + 1) {
            return path.substr(start.size());
        }
    }
    constexpr std::wstring_view windows = LR"(\systemroot\)";
    return in_small_letters(path.substr(0, windows.size())) == windows
               ? (windows_ / path.substr(windows.size())).native()
               : path;
}

// Windows looks in the folder first where the command starts, and then in its own.
std::optional<std::filesystem::path> FileFinder::find(std::wstring_view name,
                                                      const std::filesystem::path& folder) const
{
    const std::filesystem::path path = with_normal_start(expand(name));
    if (path.empty()) {
        return std::nullopt;
    }
    std::vector<std::filesystem::path> places;
    if (has_its_own_start(path.native())) {
        places.push_back(path);
    } else if (path.has_root_directory()) {
        places.push_back(windows_.root_name() / path);
    } else {
        if (!folder.empty()) {
            places.push_back(folder / path);
        }
        for (const std::filesystem::path& other : search_path_) {
            places.push_back(other / path);
        }
    }
    for (const std::filesystem::path& place : places) {
        for (const std::wstring_view ending : endings) {
            if (ending.empty() != place.has_extension()) {
                continue; // it already has one, or it needs one
            }
            if (std::optional file = existing_file(std::filesystem::path(place).concat(ending))) {
                return file;
            }
        }
    }
    // Names such as "app 1.5" only look like they have an ending.
    for (const std::filesystem::path& place : places) {
        if (std::optional file = existing_file(
                place.has_extension() ? std::filesystem::path(place).concat(L".exe") : place)) {
            return file;
        }
    }
    // A program can also tell Windows where it is.
    if (!path.has_parent_path()) {
        const std::wstring key = LR"(Software\Microsoft\Windows\CurrentVersion\App Paths\)" +
                                 path.native() + (path.has_extension() ? L"" : L".exe");
        for (const HKEY root : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
            if (const std::optional<RegistryKey> app = RegistryKey::open(root, key)) {
                std::wstring value = expand(app->text(L""));
                std::erase(value, L'"');
                if (std::optional file = existing_file(value)) {
                    return file;
                }
            }
        }
    }
    return std::nullopt;
}

std::vector<std::filesystem::path> FileFinder::files_of(std::string_view command,
                                                        const std::filesystem::path& folder) const
{
    for (const Command& way : ways_to_read(command)) {
        if (std::optional program = find(to_utf16(way.program), folder)) {
            std::vector<std::filesystem::path> files{std::move(*program)};
            add_arguments(files, way, folder);
            return files;
        }
    }
    return {};
}

std::vector<std::filesystem::path> FileFinder::files_of(const Command& command,
                                                        const std::filesystem::path& folder) const
{
    std::vector<std::filesystem::path> files;
    add(files, find(to_utf16(command.program), folder));
    add_arguments(files, command, folder);
    return files;
}

void FileFinder::add_arguments(std::vector<std::filesystem::path>& files, const Command& command,
                               const std::filesystem::path& folder) const
{
    // For most programs, everything else can be a picture, or the disk of a virtual machine. But
    // many programs of Windows can run a file, whatever it's called. Nobody knows all of them.
    const bool can_be_anything =
        does_what_arguments_say(command.program) ||
        (!files.empty() && is_inside(files.front(), to_long_path(windows_)));
    for (const std::string& name : possible_files(command.arguments)) {
        if (can_be_anything || can_run(name)) {
            add(files, find(to_utf16(name), folder));
        }
    }
}

std::optional<std::filesystem::path> FileFinder::library(std::wstring_view name) const
{
    std::optional<std::filesystem::path> file = find(name, {});
    // Many names in the registry have no ending, and there can be a program with the same one.
    if (!std::filesystem::path(name).has_extension()) {
        if (std::optional other = find(std::wstring(name) + L".dll", {})) {
            return other;
        }
    }
    return file;
}

std::optional<std::filesystem::path> FileFinder::driver(std::wstring_view name) const
{
    std::wstring path = expand(name);
    std::erase(path, L'"');
    path = with_normal_start(std::move(path));
    // A path without a drive is seen from the folder of Windows.
    if (!has_its_own_start(path)) {
        path = windows_ / std::filesystem::path(path).relative_path();
    }
    return find(path, {});
}

} // namespace ice::platform
