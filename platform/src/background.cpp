// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/background.h"

#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"
#include "unique_handle.h"

#include <windows.h>
// These only work after windows.h.
#include <shellapi.h>
#include <shlwapi.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <stdexcept>
#include <string_view>

namespace ice::platform {
namespace {

// Windows starts everything on this list when the user signs in. The user can see it in
// Task Manager, under "Startup apps".
constexpr wchar_t startup_key[] = LR"(Software\Microsoft\Windows\CurrentVersion\Run)";
constexpr wchar_t startup_name[] = L"ICE antivirus";
constexpr std::size_t longest_command = 260; // Windows ignores longer ones

constexpr wchar_t options_key[] = LR"(Software\ICE antivirus)";
constexpr wchar_t options_name[] = L"Watch";

constexpr DWORD longest_start = 60'000; // milliseconds
constexpr DWORD longest_stop = 30'000;

void write_to_registry(const wchar_t* key, const wchar_t* name, DWORD type,
                       const std::wstring& text)
{
    const LSTATUS code = RegSetKeyValueW(HKEY_CURRENT_USER, key, name, type, text.c_str(),
                                         static_cast<DWORD>((text.size() + 1) * sizeof(wchar_t)));
    if (code != ERROR_SUCCESS) {
        throw WindowsError("can't write to the registry", static_cast<std::uint32_t>(code));
    }
}

void remove_from_registry()
{
    RegDeleteKeyValueW(HKEY_CURRENT_USER, startup_key, startup_name);
    RegDeleteKeyValueW(HKEY_CURRENT_USER, options_key, options_name);
    SHDeleteEmptyKeyW(HKEY_CURRENT_USER, options_key); // it stays if there is more in it
}

// Which process the background program has, or 0 if it isn't running.
DWORD running_process()
{
    DWORD process = 0;
    if (const HWND window = FindWindowW(background_window, nullptr)) {
        GetWindowThreadProcessId(window, &process);
    }
    return process;
}

// Gives false if it isn't running.
bool stop()
{
    const HWND window = FindWindowW(background_window, nullptr);
    if (window == nullptr) {
        return false;
    }
    const UniqueHandle process(OpenProcess(SYNCHRONIZE, FALSE, running_process()));
    if (!PostMessageW(window, WM_CLOSE, 0, 0)) {
        const DWORD code = GetLastError();
        throw WindowsError("can't stop ICE in the background", code);
    }
    if (process.valid() && WaitForSingleObject(process.get(), longest_stop) != WAIT_OBJECT_0) {
        throw std::runtime_error("ICE is still busy with a large file in the background, and "
                                 "stops after that. Try again in a minute");
    }
    return true;
}

// Runs the program and waits until it's ready.
void run(const std::filesystem::path& program)
{
    // Without its own folder here, the program would stay in the current one. Nobody
    // could delete that folder while it runs.
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(program.c_str(), nullptr, nullptr, nullptr, FALSE, 0, nullptr,
                        program.parent_path().c_str(), &startup, &info)) {
        const DWORD code = GetLastError();
        throw WindowsError(std::format("can't start {}", to_display(program)), code);
    }
    const UniqueHandle process(info.hProcess);
    const UniqueHandle thread(info.hThread);

    const ULONGLONG end = GetTickCount64() + longest_start;
    while (running_process() != info.dwProcessId) {
        if (WaitForSingleObject(process.get(), 50) == WAIT_OBJECT_0) {
            throw std::runtime_error("ICE couldn't start in the background");
        }
        if (GetTickCount64() > end) {
            TerminateProcess(process.get(), 1);
            throw std::runtime_error("ICE took too long to start in the background");
        }
    }
}

} // namespace

void start_in_background(const std::filesystem::path& program,
                         const std::vector<std::wstring>& options)
{
    const std::wstring command = L'"' + program.wstring() + L'"';
    if (command.size() > longest_command) {
        throw std::runtime_error("Windows can't start ICE from a folder with such a long path");
    }
    // In the registry, every option ends with a zero, and the whole list with another one.
    std::wstring list;
    for (const std::wstring& option : options) {
        list += option + L'\0';
    }

    stop();
    try {
        write_to_registry(options_key, options_name, REG_MULTI_SZ, list);
        write_to_registry(startup_key, startup_name, REG_SZ, command);
        run(program);
    } catch (...) {
        remove_from_registry();
        throw;
    }
}

bool is_running_in_background()
{
    return running_process() != 0;
}

bool stop_in_background()
{
    remove_from_registry();
    return stop();
}

std::vector<std::wstring> background_options()
{
    // The first call only asks for the size.
    DWORD size = 0;
    LSTATUS code = RegGetValueW(HKEY_CURRENT_USER, options_key, options_name, RRF_RT_REG_MULTI_SZ,
                                nullptr, nullptr, &size);
    std::wstring list(size / sizeof(wchar_t), L'\0');
    if (code == ERROR_SUCCESS) {
        code = RegGetValueW(HKEY_CURRENT_USER, options_key, options_name, RRF_RT_REG_MULTI_SZ,
                            nullptr, list.data(), &size);
    }
    if (code != ERROR_SUCCESS && code != ERROR_FILE_NOT_FOUND) {
        throw WindowsError("can't read the options for the background",
                           static_cast<std::uint32_t>(code));
    }

    std::vector<std::wstring> options;
    for (std::size_t start = 0; start < list.size() && list[start] != L'\0';) {
        options.emplace_back(list.c_str() + start);
        start += options.back().size() + 1;
    }
    return options;
}

bool runs_as_administrator()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    const UniqueHandle owner(token);
    // "Full" means that the user has another token with fewer rights, and this program
    // doesn't use that one. Without UAC, there is only one, and nothing to choose.
    TOKEN_ELEVATION_TYPE type = TokenElevationTypeDefault;
    DWORD size = 0;
    return GetTokenInformation(token, TokenElevationType, &type, sizeof(type), &size) &&
           type == TokenElevationTypeFull;
}

bool has_all_rights()
{
    std::array<BYTE, SECURITY_MAX_SID_SIZE> administrators{};
    auto size = static_cast<DWORD>(administrators.size());
    BOOL is_one = FALSE;
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators.data(), &size) &&
           CheckTokenMembership(nullptr, administrators.data(), &is_one) && is_one;
}

std::optional<std::uint32_t> run_again_as_administrator(const std::wstring& arguments)
{
    const std::wstring program = path_of_this_program();
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = L"runas";
    info.lpFile = program.c_str();
    info.lpParameters = arguments.c_str();
    info.nShow = SW_HIDE;
    if (!ShellExecuteExW(&info)) {
        const DWORD code = GetLastError();
        if (code == ERROR_CANCELLED) {
            return std::nullopt;
        }
        throw WindowsError("can't start ICE as administrator", code);
    }
    const UniqueHandle process(info.hProcess);
    DWORD code = 1;
    WaitForSingleObject(process.get(), INFINITE);
    GetExitCodeProcess(process.get(), &code);
    return code;
}

bool is_marked_as_downloaded(const std::filesystem::path& file)
{
    const std::wstring mark = file.wstring() + L":Zone.Identifier";
    return GetFileAttributesW(mark.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::filesystem::path path_of_this_program()
{
    std::wstring path(32'768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0 || length == path.size()) {
        const DWORD code = GetLastError();
        throw WindowsError("can't find the folder of ICE", code);
    }
    path.resize(length);
    return path;
}

} // namespace ice::platform
