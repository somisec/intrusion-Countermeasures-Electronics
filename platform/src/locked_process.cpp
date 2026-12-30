// SPDX-License-Identifier: GPL-3.0-or-later
#include "locked_process.h"

#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"

#include <userenv.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <random>
#include <string>
#include <vector>

namespace ice::platform {
namespace {

// More than ICE ever needs, even with 256 threads. A file that makes the program ask for more
// must not fill the memory of the PC.
constexpr std::size_t most_memory = 3ULL * 1024 * 1024 * 1024;

// These are walls that Windows puts up when the program starts. The program can't take any of
// them down again.
using Walls = std::array<DWORD64, 2>;
constexpr Walls all_walls{
    // Every start puts the code in other places, so an attacker has to guess where it is.
    PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON |
        // The program ends as soon as its memory or a handle is damaged.
        PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON |
        // No memory can become code, so an attacker can't bring any.
        PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON |
        // Calls can only go to the start of a function.
        PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON |
        // Only DLLs from Microsoft, and only from System32.
        PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON |
        // The part of Windows for windows and fonts is huge, and had many security holes.
        PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_FONT_DISABLE_ALWAYS_ON,

    // The processor checks that a function returns to where it came from.
    PROCESS_CREATION_MITIGATION_POLICY2_CET_USER_SHADOW_STACKS_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY2_STRICT_CONTROL_FLOW_GUARD_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY2_LOADER_INTEGRITY_CONTINUITY_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY2_MODULE_TAMPERING_PROTECTION_ALWAYS_ON |
        // No commands for the file system. It has many of them, and this program needs none.
        PROCESS_CREATION_MITIGATION_POLICY2_FSCTL_SYSTEM_CALL_DISABLE_ALWAYS_ON};

// An older Windows doesn't know the last one, and then it doesn't start the program at all.
constexpr Walls older_walls{
    all_walls[0],
    all_walls[1] & ~PROCESS_CREATION_MITIGATION_POLICY2_FSCTL_SYSTEM_CALL_DISABLE_ALWAYS_ON};

[[noreturn]] void fail(std::string_view action, DWORD code)
{
    throw WindowsError(action, code);
}

// What Windows should know about the new program.
class Attributes {
public:
    Attributes()
    {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, most, 0, &size);
        memory_.resize(size);
        if (!InitializeProcThreadAttributeList(get(), most, 0, &size)) {
            fail("can't prepare a program", GetLastError());
        }
    }
    ~Attributes() { DeleteProcThreadAttributeList(get()); }

    Attributes(const Attributes&) = delete;
    Attributes& operator=(const Attributes&) = delete;

    // Windows only keeps a pointer, so the value has to stay where it is.
    template <typename Value> void set(DWORD_PTR attribute, const Value& value)
    {
        if (!UpdateProcThreadAttribute(get(), 0, attribute, const_cast<Value*>(&value),
                                       sizeof(value), nullptr, nullptr)) {
            fail("can't prepare a program", GetLastError());
        }
    }

    [[nodiscard]] LPPROC_THREAD_ATTRIBUTE_LIST get() noexcept
    {
        return reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(memory_.data());
    }

private:
    static constexpr DWORD most = 8;
    std::vector<std::byte> memory_;
};

// An app container is Windows' own sandbox, made for apps from the Store. Each has an identity
// of its own, and hardly anything on a PC lets it in.
//
// Windows only starts a program in a container that it knows. But after the start, it doesn't
// need the entry for it anymore. So ICE removes it at once and leaves nothing behind, and the
// program has no folder that it could write to.
class AppContainer {
public:
    AppContainer()
        : name_(std::format(L"ICE.worker.{}.{:08x}", GetCurrentProcessId(), std::random_device{}()))
    {
        const HRESULT result = CreateAppContainerProfile(
            name_.c_str(), L"ICE", L"ICE's sandbox", nullptr, 0, &capabilities_.AppContainerSid);
        if (FAILED(result)) {
            fail("can't make a sandbox", static_cast<DWORD>(HRESULT_CODE(result)));
        }
    }
    ~AppContainer()
    {
        DeleteAppContainerProfile(name_.c_str());
        FreeSid(capabilities_.AppContainerSid);
    }

    AppContainer(const AppContainer&) = delete;
    AppContainer& operator=(const AppContainer&) = delete;

    // It has no capabilities. Even the access to the internet would be one.
    [[nodiscard]] const SECURITY_CAPABILITIES& capabilities() const noexcept
    {
        return capabilities_;
    }

private:
    std::wstring name_;
    SECURITY_CAPABILITIES capabilities_{};
};

std::wstring folder_of_windows(UINT(WINAPI* get)(LPWSTR, UINT))
{
    std::wstring folder(MAX_PATH, L'\0');
    folder.resize(get(folder.data(), static_cast<UINT>(folder.size())));
    return folder;
}

// Other programs like to put secrets into the environment, so the new one doesn't get ICE's
// own. For a container, Windows insists on the three folders and puts others in their place.
std::wstring small_environment()
{
    std::wstring all;
    for (const std::wstring& one : {std::wstring(L"LOCALAPPDATA=C:\\"),
                                    L"SystemRoot=" + folder_of_windows(GetSystemWindowsDirectoryW),
                                    std::wstring(L"TEMP=C:\\"), std::wstring(L"TMP=C:\\")}) {
        all += one;
        all += L'\0';
    }
    return all; // Windows looks for two zeros at the end, and every wstring has one more
}

UniqueHandle make_job()
{
    UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = most_memory;
    if (!job.valid() || !SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation,
                                                 &limits, sizeof(limits))) {
        fail("can't set the limits for a program", GetLastError());
    }
    return job;
}

// Asks Windows whether the program really is in a container.
bool is_in_container(HANDLE process)
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
        return false;
    }
    const UniqueHandle owner(token);
    DWORD answer = 0;
    DWORD size = 0;
    return GetTokenInformation(token, TokenIsAppContainer, &answer, sizeof(answer), &size) &&
           answer != 0;
}

UniqueHandle start(const std::filesystem::path& program, HANDLE handle, HANDLE job,
                   const AppContainer* container = nullptr, const Walls& walls = {})
{
    Attributes attributes;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handle);
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, job);

    // Without this, the container can still open whatever is open to all apps.
    constexpr DWORD not_like_all_apps = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    constexpr DWORD no_programs = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    if (container != nullptr) {
        attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, container->capabilities());
        attributes.set(PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, not_like_all_apps);
        attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, no_programs);
        attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, walls);
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes.get();
    std::wstring command =
        std::format(L"\"{}\" {}", program.native(), reinterpret_cast<std::uintptr_t>(handle));
    std::wstring environment = small_environment();
    const std::wstring folder = folder_of_windows(GetSystemDirectoryW);
    // A console is another program, and one in a container can't start any. DETACHED_PROCESS tells
    // Windows that this one doesn't need a console.
    constexpr DWORD flags =
        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS;
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, TRUE, flags,
                        environment.data(), folder.c_str(), &startup.StartupInfo, &process)) {
        const DWORD code = GetLastError();
        fail(std::format("can't start {}", to_display(program)), code);
    }
    CloseHandle(process.hThread);
    return UniqueHandle(process.hProcess);
}

UniqueHandle start_locked(const std::filesystem::path& program, HANDLE handle, HANDLE job)
{
    const AppContainer container;
    const auto start_with = [&](const Walls& walls) {
        return start(program, handle, job, &container, walls);
    };
    UniqueHandle process = [&] {
        try {
            return start_with(all_walls);
        } catch (const WindowsError& error) {
            if (error.code() != ERROR_INVALID_PARAMETER) {
                throw;
            }
            return start_with(older_walls);
        }
    }();
    if (!is_in_container(process.get())) {
        TerminateJobObject(job, 1);
        fail(std::format("can't lock up {}", to_display(program)), ERROR_NOT_SUPPORTED);
    }
    return process;
}

} // namespace

LockedProcess::LockedProcess(const std::filesystem::path& program, HANDLE handle,
                             const Settings& settings)
    : job_(make_job()), process_(settings.locked ? start_locked(program, handle, job_.get())
                                                 : start(program, handle, job_.get()))
{
    if (settings.in_background) {
        // That includes the files that it reads: Windows keeps those in memory for a while,
        // and they shouldn't push out the ones that the user works with.
        MEMORY_PRIORITY_INFORMATION low{MEMORY_PRIORITY_LOW};
        SetProcessInformation(process_.get(), ProcessMemoryPriority, &low, sizeof(low));
    }
}

bool LockedProcess::has_ended() const noexcept
{
    return WaitForSingleObject(process_.get(), 0) == WAIT_OBJECT_0;
}

std::uint32_t LockedProcess::end() const noexcept
{
    // If it has ended already, this changes nothing.
    TerminateJobObject(job_.get(), 0);
    WaitForSingleObject(process_.get(), 10'000);
    DWORD code = 0;
    GetExitCodeProcess(process_.get(), &code);
    return code;
}

} // namespace ice::platform
