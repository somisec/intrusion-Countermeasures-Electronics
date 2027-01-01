// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/startup.h"

#include "com.h"
#include "ice/command_line.h"
#include "ice/hidden_word.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "known_folder.h"
#include "registry_key.h"
#include "startup_places.h"
#include "unique_handle.h"

#include <windows.h>
// These only work after windows.h.
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <memory>
#include <optional>
#include <string_view>
#include <system_error>
#include <utility>

namespace ice::platform {
namespace {

// Every account has a number, such as S-1-5-21-...-1001.
std::wstring text_of(PSID id)
{
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(id, &text)) {
        return {};
    }
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> owner(text, LocalFree);
    return text;
}

std::wstring id_of_this_user()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return {};
    }
    const UniqueHandle owner(token);
    std::vector<std::max_align_t> buffer(256 / sizeof(std::max_align_t));
    DWORD size = 0;
    if (!GetTokenInformation(token, TokenUser, buffer.data(),
                             static_cast<DWORD>(buffer.size() * sizeof(std::max_align_t)), &size)) {
        return {};
    }
    return text_of(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid);
}

// Whether Windows itself or an administrator has made this file. A few folders of Windows are open
// for everybody, such as C:\Windows\Temp. But a file always belongs to whoever has made it.
bool belongs_to_administrators(const std::filesystem::path& file)
{
    // The part of Windows that installs updates.
    constexpr std::wstring_view installer =
        L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR security = nullptr;
    if (GetNamedSecurityInfoW(file.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
                              nullptr, nullptr, nullptr, &security) != ERROR_SUCCESS) {
        return false;
    }
    const std::unique_ptr<void, decltype(&LocalFree)> memory(security, LocalFree);
    return IsWellKnownSid(owner, WinLocalSystemSid) ||
           IsWellKnownSid(owner, WinBuiltinAdministratorsSid) || text_of(owner) == installer;
}

std::filesystem::path profile_of(const std::wstring& id)
{
    const std::optional<RegistryKey> profile = RegistryKey::open(
        HKEY_LOCAL_MACHINE, LR"(Software\Microsoft\Windows NT\CurrentVersion\ProfileList\)" + id);
    return profile ? FileFinder().expand(profile->text(L"ProfileImagePath")) : std::wstring();
}

// Normally, it's always the same one. But somebody can write down another one in the registry.
std::filesystem::path startup_folder_of(const RegistryRoot& user)
{
    const std::optional<RegistryKey> folders = RegistryKey::open(
        user.key, LR"(Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders)");
    const std::wstring folder = folders ? folders->text(L"Startup") : std::wstring();
    return user.files.expand(
        folder.empty() ? LR"(%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup)" : folder);
}

// PowerShell runs these scripts every time when it starts.
void read_powershell_profiles(StartupList& list)
{
    const std::filesystem::path documents = known_folder(FOLDERID_Documents);
    const std::filesystem::path system = known_folder(FOLDERID_System);
    const std::filesystem::path programs = known_folder(FOLDERID_ProgramFiles);
    for (const std::filesystem::path& folder :
         {documents / L"WindowsPowerShell", documents / L"PowerShell",
          system / LR"(WindowsPowerShell\v1.0)", programs / LR"(PowerShell\7)"}) {
        if (!is_on_this_pc(folder)) {
            list.unreadable.push_back(to_display(folder)); // companies can have it on a server
            continue;
        }
        for (const wchar_t* const name : {L"profile.ps1", L"Microsoft.PowerShell_profile.ps1"}) {
            const std::filesystem::path file = folder / name;
            std::error_code ignored;
            if (std::filesystem::is_regular_file(file, ignored)) {
                add_entry(list, {.when = StartsWith::program,
                                 .name = to_utf8(name),
                                 .place = to_display(folder),
                                 .command = to_utf8(file.native()),
                                 .files = {to_long_path(file)},
                                 .is_from_others = true});
            }
        }
    }
}

void add_new(std::vector<std::filesystem::path>& files, std::vector<std::filesystem::path> more)
{
    for (std::filesystem::path& file : more) {
        if (std::ranges::find(files, file) == files.end()) {
            files.push_back(std::move(file));
        }
    }
}

// Whether a path starts like C:\ or %TEMP%\.
bool starts_with_drive(std::string_view path)
{
    return path.size() > 2 && (path[1] == ':' || path[0] == '%');
}

// Whether a path leads to another computer, such as \\server\folder\a.exe, or to a device. The
// path \\?\C:\a.exe is a normal one.
bool is_address(std::string_view path)
{
    return path.starts_with("\\\\") &&
           !((path.starts_with("\\\\?\\") || path.starts_with("\\\\.\\")) &&
             starts_with_drive(path.substr(4)));
}

// Whether a command starts something at such an address. A backup that only writes something there
// doesn't count.
bool is_elsewhere(const StartupEntry& entry)
{
    const std::vector<Command> ways = ways_to_read(entry.command);
    if (ways.empty()) {
        return false;
    }
    const bool can_be_anything = does_what_arguments_say(ways.front().program);
    return is_address(ways.front().program) ||
           std::ranges::any_of(possible_files(entry.command), [&](const std::string& file) {
               return is_address(file) && (can_be_anything || can_run(file));
           });
}

// Windows itself has entries without a file, and so have programs that somebody has removed. Those
// were in the folders for programs, and only administrators can write there.
bool names_a_lost_file(const StartupEntry& entry)
{
    const std::vector<Command> ways = ways_to_read(entry.command);
    if (!entry.files.empty() || ways.empty() || !starts_with_drive(ways.front().program)) {
        return false;
    }
    // It doesn't matter which user it is, as long as it's not Windows itself.
    const FileFinder somebody(known_folder(FOLDERID_UserProfiles));
    const std::string path =
        to_utf8(in_small_letters(somebody.expand(to_utf16(ways.front().program))));
    const std::array folders{FOLDERID_Windows, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86};
    return std::ranges::none_of(folders, [&path](const KNOWNFOLDERID& id) {
        // Without quotes, the program can be C:\Program up to here.
        const std::string folder = to_utf8(in_small_letters(known_folder(id).native()));
        return path.starts_with(folder) || folder.starts_with(path);
    });
}

bool is_only_a_command(const StartupEntry& entry)
{
    if (entry.files.size() != 1) {
        return false;
    }
    const std::filesystem::path& file = entry.files[0];
    // Nobody knows everything that the programs of Windows can do for others.
    const bool can_do_anything =
        does_what_arguments_say(to_utf8(file.native())) ||
        (entry.is_from_others && is_inside(file, to_long_path(known_folder(FOLDERID_Windows))));
    if (!can_do_anything) {
        return false;
    }
    const std::string program = short_name_of(to_utf8(file.native()));
    return std::ranges::any_of(ways_to_read(entry.command), [&program](const Command& way) {
        const bool is_service_of_windows = program == "msiexec" && way.arguments == "/V";
        return short_name_of(way.program) == program && !way.arguments.empty() &&
               !is_service_of_windows;
    });
}

} // namespace

StartupEntry& add_entry(StartupList& list, StartupEntry entry)
{
    entry.is_elsewhere = is_elsewhere(entry);
    entry.is_only_a_command = is_only_a_command(entry);
    entry.names_a_lost_file = names_a_lost_file(entry);
    return list.entries.emplace_back(std::move(entry));
}

StartupList find_startup_entries()
{
    StartupList list;
    const ComSession com;
    const RegistryRoot machine{
        .key = HKEY_LOCAL_MACHINE, .name = "HKLM", .files = FileFinder(), .is_user = false};
    read_registry_places(machine, machine, list);
    read_services(machine, list);
    read_wmi(machine.files, list);

    // Windows only loads the settings of users who are signed in.
    const std::wstring this_user = id_of_this_user();
    const RegistryRoot me{.key = HKEY_CURRENT_USER,
                          .name = "HKCU",
                          .files = FileFinder(profile_of(this_user)),
                          .is_user = true};
    read_registry_places(me, machine, list);
    read_replaced_classes(me, machine, list);
    read_startup_folder(known_folder(FOLDERID_Startup), me, list);
    read_startup_folder(known_folder(FOLDERID_CommonStartup), machine, list);
    read_powershell_profiles(list);
    read_tasks(me, machine, list);
    const std::optional<RegistryKey> users = RegistryKey::open(HKEY_USERS, L"");
    for (const std::wstring& id : users ? users->keys() : std::vector<std::wstring>()) {
        if (!id.starts_with(L"S-1-5-") || id.ends_with(L"_Classes") || id == this_user) {
            continue;
        }
        if (const std::optional<RegistryKey> key = RegistryKey::open(HKEY_USERS, id)) {
            const RegistryRoot user{.key = key->get(),
                                    .name = "HKU\\" + to_utf8(id),
                                    .files = FileFinder(profile_of(id)),
                                    .is_user = true};
            read_registry_places(user, machine, list);
            read_replaced_classes(user, machine, list);
            read_startup_folder(startup_folder_of(user), user, list);
        }
    }
    return list;
}

bool sees_all_tasks()
{
    std::array<BYTE, SECURITY_MAX_SID_SIZE> administrators{};
    auto size = static_cast<DWORD>(administrators.size());
    BOOL is_one = FALSE;
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators.data(), &size) &&
           CheckTokenMembership(nullptr, administrators.data(), &is_one) && is_one;
}

void follow(const ShortcutInfo& shortcut, StartupEntry& entry)
{
    if (shortcut.targets.empty()) {
        return;
    }
    StartupEntry target{.command = '"' + shortcut.targets.front() + '"' +
                                   (shortcut.arguments.empty() ? "" : " ") + shortcut.arguments,
                        .is_from_others = entry.is_from_others};
    const FileFinder finder(profile_of(id_of_this_user()));
    for (const std::string& path : shortcut.targets) {
        add_new(target.files, finder.files_of(Command{path, shortcut.arguments}));
    }
    entry.is_only_a_command = entry.is_only_a_command || is_only_a_command(target);
    entry.is_elsewhere = entry.is_elsewhere || is_elsewhere(target);
    entry.command += " [" + target.command + ']';
    add_new(entry.files, std::move(target.files));
}

bool is_kept_by_windows(const std::filesystem::path& file)
{
    const std::filesystem::path path = to_long_path(file);
    const auto contains_path = [&path](const std::filesystem::path& folder) {
        return !folder.empty() && is_inside(path, to_long_path(folder));
    };
    const bool is_in_folder =
        contains_path(known_folder(FOLDERID_Windows)) ||
        contains_path(known_folder(FOLDERID_ProgramFiles)) ||
        contains_path(known_folder(FOLDERID_ProgramFilesX86)) ||
        // Defender updates itself in this one.
        contains_path(known_folder(FOLDERID_ProgramData) / LR"(Microsoft\Windows Defender)");
    return is_in_folder && belongs_to_administrators(path);
}

std::string fake_name_of(const std::filesystem::path& file)
{
    // All of these run on every PC.
    constexpr auto names =
        hidden_words("audiodg", "conhost", "csrss", "ctfmon", "dllhost", "dwm", "explorer",
                     "lsaiso", "lsass", "rundll32", "runtimebroker", "services", "sihost", "smss",
                     "spoolsv", "svchost", "taskhostw", "wininit", "winlogon", "wmiprvse");
    constexpr HiddenWord in_the_first_folder("explorer");
    const std::string name = to_safe_utf8(file.filename());
    const std::string short_name = short_name_of(name);
    const bool is_known = short_name.size() + 4 == name.size() && // without .exe
                          is_one_of(short_name, names);
    const std::filesystem::path windows = to_long_path(known_folder(FOLDERID_Windows));
    std::vector<std::filesystem::path> usual_folders{windows / L"System32", windows / L"SysWOW64",
                                                     windows / LR"(System32\wbem)",
                                                     windows / LR"(SysWOW64\wbem)"};
    if (in_the_first_folder == short_name) {
        usual_folders.push_back(windows);
    }
    const std::filesystem::path folder = to_long_path(file).parent_path();
    if (!is_known || std::ranges::any_of(usual_folders, [&folder](const auto& usual) {
            return CompareStringOrdinal(folder.c_str(), -1, usual.c_str(), -1, TRUE) == CSTR_EQUAL;
        })) {
        return {};
    }
    return std::format("{} is the name of a part of Windows, but this file is somewhere else",
                       name);
}

} // namespace ice::platform
