// SPDX-License-Identifier: GPL-3.0-or-later
// ice-service, which hears from Windows about every program that starts, and tells ICE in the
// background. `ice programs on` sets it up, and then Windows starts it together with the PC.
//
// Everything that it does is in platform/src/program_reporter.cpp. This file only talks to the part
// of Windows that controls services.

#include "ice/platform/program_reporter.h"
#include "ice/platform/windows_error.h"

#include <windows.h>

#include <cstdio>
#include <exception>

namespace {

// Windows calls the functions below without a way to hand over anything else.
SERVICE_STATUS_HANDLE service = nullptr;
HANDLE stop = nullptr; // an event

void say(DWORD state, DWORD error = ERROR_SUCCESS)
{
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwControlsAccepted =
        state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode = error;
    status.dwWaitHint = state == SERVICE_RUNNING || state == SERVICE_STOPPED ? 0 : 10'000;
    SetServiceStatus(service, &status);
}

// From here on, this program can't do a few things anymore that only an attacker would want. If
// Windows doesn't know one of them, the others still help.
void lock_up()
{
    const auto set = [](PROCESS_MITIGATION_POLICY what, auto policy) {
        SetProcessMitigationPolicy(what, &policy, sizeof(policy));
    };
    // No memory can become code.
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY code{};
    code.ProhibitDynamicCode = 1;
    set(ProcessDynamicCodePolicy, code);

    // Only DLLs from Microsoft, and only from this PC.
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY signatures{};
    signatures.MicrosoftSignedOnly = 1;
    set(ProcessSignaturePolicy, signatures);
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY libraries{};
    libraries.NoRemoteImages = 1;
    libraries.NoLowMandatoryLabelImages = 1;
    libraries.PreferSystem32Images = 1;
    set(ProcessImageLoadPolicy, libraries);
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extensions{};
    extensions.DisableExtensionPoints = 1;
    set(ProcessExtensionPointDisablePolicy, extensions);

    // It can't start other programs.
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY programs{};
    programs.NoChildProcessCreation = 1;
    set(ProcessChildProcessPolicy, programs);

    // It ends as soon as it uses a wrong handle.
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY handles{};
    handles.RaiseExceptionOnInvalidHandleReference = 1;
    handles.HandleExceptionsPermanentlyEnabled = 1;
    set(ProcessStrictHandleCheckPolicy, handles);

    // And it has no windows.
    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY windows{};
    windows.DisallowWin32kSystemCalls = 1;
    set(ProcessSystemCallDisablePolicy, windows);
}

DWORD WINAPI on_control(DWORD control, DWORD, void*, void*)
{
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        say(SERVICE_STOP_PENDING);
        SetEvent(stop);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void WINAPI run_service(DWORD, LPWSTR*)
{
    service = RegisterServiceCtrlHandlerExW(L"", on_control, nullptr);
    stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (service == nullptr || stop == nullptr) {
        return;
    }
    say(SERVICE_START_PENDING);
    DWORD error = ERROR_SUCCESS;
    try {
        ice::platform::report_programs({}, stop, [] { say(SERVICE_RUNNING); });
    } catch (const ice::platform::WindowsError& problem) {
        error = problem.code();
    } catch (const std::exception&) {
        error = ERROR_NOT_ENOUGH_MEMORY;
    }
    say(SERVICE_STOPPED, error);
}

} // namespace

int wmain()
{
    // From here on, Windows only loads DLLs from its own folder.
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    lock_up();

    // With a process of its own, a service doesn't need a name here.
    wchar_t name[] = L"";
    const SERVICE_TABLE_ENTRYW table[] = {{name, run_service}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) {
        std::fputs("This is a part of ICE that only Windows can start. To turn it on, use: ice "
                   "programs on\n",
                   stderr);
        return 1;
    }
    return 0;
}
