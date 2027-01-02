// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/program_check.h"

#include "ice/platform/program_reporter.h"
#include "ice/platform/windows_error.h"
#include "program_pipe.h"
#include "protected_folder.h"
#include "report_session.h"

#include <windows.h>
// These only work after windows.h.
#include <evntcons.h>
#include <evntrace.h>
#include <ntsecapi.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ice::platform {
namespace {

constexpr wchar_t name_of_program[] = L"ice-service.exe";
constexpr DWORD longest_start = 30'000; // in milliseconds
constexpr DWORD longest_stop = 30'000;

// What the account of the service may do with a session that listens to the core of Windows, and
// with the core itself. With less than that, Windows says no.
constexpr ULONG rights_for_session =
    TRACELOG_CREATE_REALTIME | TRACELOG_ACCESS_REALTIME | TRACELOG_GUID_ENABLE | WMIGUID_QUERY;
constexpr ULONG rights_for_core = TRACELOG_GUID_ENABLE;

// A handle to a service, or to the part of Windows that has the list of them. It closes itself.
class ServiceHandle {
public:
    explicit ServiceHandle(SC_HANDLE handle) noexcept : handle_(handle) {}
    ~ServiceHandle()
    {
        if (handle_ != nullptr) {
            CloseServiceHandle(handle_);
        }
    }

    ServiceHandle(ServiceHandle&& other) noexcept : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    ServiceHandle(const ServiceHandle&) = delete;
    ServiceHandle& operator=(const ServiceHandle&) = delete;
    ServiceHandle& operator=(ServiceHandle&&) = delete;

    [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] SC_HANDLE get() const noexcept { return handle_; }

private:
    SC_HANDLE handle_;
};

[[noreturn]] void fail(std::string_view action, DWORD code = GetLastError())
{
    throw WindowsError(action, code);
}

ServiceHandle list_of_services(DWORD access)
{
    ServiceHandle list(OpenSCManagerW(nullptr, nullptr, access));
    if (!list.valid()) {
        fail("can't look at the services of Windows");
    }
    return list;
}

// Gives nothing if there is no such service.
std::optional<ServiceHandle> open_service(DWORD access)
{
    const ServiceHandle list = list_of_services(SC_MANAGER_CONNECT);
    ServiceHandle service(OpenServiceW(list.get(), name_of_service, access));
    if (!service.valid()) {
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
            return std::nullopt;
        }
        fail("can't look at the service of ICE");
    }
    return service;
}

SERVICE_STATUS_PROCESS state_of(const ServiceHandle& service)
{
    SERVICE_STATUS_PROCESS state{};
    DWORD size = 0;
    if (!QueryServiceStatusEx(service.get(), SC_STATUS_PROCESS_INFO,
                              reinterpret_cast<BYTE*>(&state), sizeof(state), &size)) {
        fail("can't look at the service of ICE");
    }
    return state;
}

// Why a service isn't running.
DWORD reason_in(const SERVICE_STATUS_PROCESS& state)
{
    return state.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR ? state.dwServiceSpecificExitCode
                                                                 : state.dwWin32ExitCode;
}

void stop(const ServiceHandle& service)
{
    // The process can need a moment longer than the service in it.
    const UniqueHandle process(OpenProcess(SYNCHRONIZE, FALSE, state_of(service).dwProcessId));
    SERVICE_STATUS ignored{};
    if (!ControlService(service.get(), SERVICE_CONTROL_STOP, &ignored) &&
        GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
        fail("can't stop the service of ICE");
    }
    const ULONGLONG end = GetTickCount64() + longest_stop;
    while (state_of(service).dwCurrentState != SERVICE_STOPPED) {
        if (GetTickCount64() > end) {
            throw std::runtime_error("the service of ICE doesn't stop");
        }
        Sleep(20);
    }
    if (process.valid()) {
        WaitForSingleObject(process.get(), longest_stop);
    }
}

void start(const ServiceHandle& service)
{
    if (!StartServiceW(service.get(), 0, nullptr)) {
        fail("can't start the service of ICE");
    }
    const ULONGLONG end = GetTickCount64() + longest_start;
    while (true) {
        const SERVICE_STATUS_PROCESS state = state_of(service);
        if (state.dwCurrentState == SERVICE_RUNNING) {
            return;
        }
        if (state.dwCurrentState == SERVICE_STOPPED) {
            fail("the service of ICE has stopped again", reason_in(state));
        }
        if (GetTickCount64() > end) {
            throw std::runtime_error("the service of ICE doesn't start");
        }
        Sleep(20);
    }
}

template <typename Value> void set(const ServiceHandle& service, DWORD what, const Value& value)
{
    if (!ChangeServiceConfig2W(service.get(), what, const_cast<Value*>(&value))) {
        fail("can't set up the service of ICE");
    }
}

// Makes the service, or sets up an old one in the same way.
ServiceHandle set_up_service(const std::wstring& command)
{
    constexpr wchar_t title[] = L"ICE antivirus programs";
    const ServiceHandle list = list_of_services(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    std::optional<ServiceHandle> service = open_service(SERVICE_ALL_ACCESS);
    if (!service) {
        service.emplace(CreateServiceW(list.get(), name_of_service, title, SERVICE_ALL_ACCESS,
                                       SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                       SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr,
                                       nullptr, account_of_service, nullptr));
        if (!service->valid()) {
            fail("can't make a service");
        }
    } else if (!ChangeServiceConfigW(service->get(), SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                     SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr,
                                     nullptr, account_of_service, nullptr, title)) {
        fail("can't set up the service of ICE");
    }

    std::wstring text = L"Tells ICE which programs start on this PC. It doesn't look into any "
                        L"files, and may do nothing else.";
    set(*service, SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTIONW{text.data()});

    // It can only write where somebody has allowed it for exactly this service, and that's nowhere.
    set(*service, SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_SID_INFO{SERVICE_SID_TYPE_RESTRICTED});

    // Windows takes all other rights away from it. Every one of them ends with a zero, and the list
    // with one more.
    std::wstring rights = std::wstring(right_for_reports) + L'\0' + SE_CHANGE_NOTIFY_NAME + L'\0';
    set(*service, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
        SERVICE_REQUIRED_PRIVILEGES_INFOW{rights.data()});

    // If something goes wrong, Windows starts it again, and after the third time only every ten
    // minutes.
    std::array<SC_ACTION, 3> again{SC_ACTION{SC_ACTION_RESTART, 1'000},
                                   SC_ACTION{SC_ACTION_RESTART, 60'000},
                                   SC_ACTION{SC_ACTION_RESTART, 600'000}};
    SERVICE_FAILURE_ACTIONSW actions{};
    actions.dwResetPeriod = 24 * 60 * 60; // in seconds
    actions.cActions = static_cast<DWORD>(again.size());
    actions.lpsaActions = again.data();
    set(*service, SERVICE_CONFIG_FAILURE_ACTIONS, actions);
    set(*service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONS_FLAG{TRUE});
    return std::move(*service);
}

using Account = std::unique_ptr<void, decltype(&LocalFree)>;

// The number of the account of the service. Empty if there is no such account.
Account account()
{
    PSID id = nullptr;
    ConvertStringSidToSidW(id_of_account(account_of_service).c_str(), &id);
    return {id, LocalFree};
}

// Gives the account the right to ask the core of Windows, or takes all rights away from it.
DWORD change_rights(PSID account, bool has_right)
{
    LSA_OBJECT_ATTRIBUTES attributes{};
    LSA_HANDLE policy = nullptr;
    NTSTATUS status = LsaOpenPolicy(
        nullptr, &attributes,
        POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT | POLICY_VIEW_LOCAL_INFORMATION, &policy);
    if (status == 0) {
        std::wstring name = right_for_reports;
        LSA_UNICODE_STRING right{};
        right.Buffer = name.data();
        right.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t));
        right.MaximumLength = static_cast<USHORT>(right.Length + sizeof(wchar_t));
        status = has_right ? LsaAddAccountRights(policy, account, &right, 1)
                           : LsaRemoveAccountRights(policy, account, TRUE, nullptr, 0);
        LsaClose(policy);
    }
    return LsaNtStatusToWinError(status);
}

// Who may do what with something that reports events. Windows has a list for each of them.
struct Entry {
    std::vector<std::uint8_t> account;
    ULONG rights = 0;
    bool is_allowed = true;
};
std::vector<Entry> entries_of(GUID what)
{
    ULONG size = 0;
    EventAccessQuery(&what, nullptr, &size);
    std::vector<std::max_align_t> security(size / sizeof(std::max_align_t) + 1);
    PACL list = nullptr;
    BOOL is_there = FALSE;
    BOOL is_default = FALSE;
    std::vector<Entry> entries;
    if (size == 0 || EventAccessQuery(&what, security.data(), &size) != ERROR_SUCCESS ||
        !GetSecurityDescriptorDacl(security.data(), &is_there, &list, &is_default) || !is_there ||
        list == nullptr) {
        return entries;
    }
    for (DWORD i = 0; i < list->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(list, i, &entry)) {
            continue;
        }
        const BYTE type = static_cast<const ACE_HEADER*>(entry)->AceType;
        if (type != ACCESS_ALLOWED_ACE_TYPE && type != ACCESS_DENIED_ACE_TYPE) {
            continue;
        }
        // Both have the same parts.
        auto* const allowed = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        auto* const account = reinterpret_cast<const std::uint8_t*>(&allowed->SidStart);
        entries.push_back({.account = {account, account + GetLengthSid(&allowed->SidStart)},
                           .rights = allowed->Mask,
                           .is_allowed = type == ACCESS_ALLOWED_ACE_TYPE});
    }
    return entries;
}

// Windows can only add entries, or replace all of them. So this puts the others back.
void remove_from_list(GUID what, PSID account)
{
    std::vector<Entry> entries = entries_of(what);
    const auto is_account = [account](const Entry& entry) {
        return EqualSid(const_cast<std::uint8_t*>(entry.account.data()), account) != FALSE;
    };
    if (std::ranges::none_of(entries, is_account)) {
        return;
    }
    std::erase_if(entries, is_account);
    ULONG how = EventSecuritySetDACL;
    for (Entry& entry : entries) {
        EventAccessControl(&what, how, entry.account.data(), entry.rights, entry.is_allowed);
        how = EventSecurityAddDACL;
    }
}

void allow_reports(PSID account)
{
    if (const DWORD code = change_rights(account, true); code != ERROR_SUCCESS) {
        fail("can't give the service of ICE its right", code);
    }
    for (const auto& [what, rights] : {std::pair(id_of_session(), rights_for_session),
                                       std::pair(id_of_core(), rights_for_core)}) {
        remove_from_list(what, account); // from an older version
        GUID id = what;
        if (const ULONG code = EventAccessControl(&id, EventSecurityAddDACL, account, rights, TRUE);
            code != ERROR_SUCCESS) {
            fail("can't let the service of ICE listen to Windows", code);
        }
    }
}

void forbid_reports(PSID account)
{
    remove_from_list(id_of_core(), account);
    GUID session = id_of_session();
    EventAccessRemove(&session); // nobody else has one with this id
    change_rights(account, false);
}

} // namespace

ProgramCheck look_at_program_check(const std::filesystem::path& folder_of_ice)
{
    const std::optional<ServiceHandle> service = open_service(SERVICE_QUERY_STATUS);
    if (!service) {
        return {};
    }
    const SERVICE_STATUS_PROCESS state = state_of(*service);
    ProgramCheck check{.is_on = true,
                       .is_running = state.dwCurrentState == SERVICE_RUNNING,
                       .error = state.dwCurrentState == SERVICE_STOPPED ? reason_in(state) : 0};
    try {
        check.is_up_to_date = contents_of(protected_folder() / name_of_program) ==
                              contents_of(folder_of_ice / name_of_program);
    } catch (const WindowsError&) {
        check.is_up_to_date = false; // one of them is missing
    }
    return check;
}

void turn_on_program_check(const std::filesystem::path& folder_of_ice)
{
    const std::vector<std::uint8_t> program = contents_of(folder_of_ice / name_of_program);
    if (const std::optional<ServiceHandle> old = open_service(SERVICE_ALL_ACCESS)) {
        stop(*old);
    }
    try {
        delete_from_protected_folder(name_of_program); // it can still be in use
        write_to_protected_folder(name_of_program, program);
        const ServiceHandle service =
            set_up_service(L'"' + (protected_folder() / name_of_program).native() + L'"');
        const Account id = account();
        if (!id) {
            fail("can't find the account of the service");
        }
        allow_reports(id.get());
        start(service);
    } catch (const std::exception&) {
        turn_off_program_check();
        throw;
    }
}

bool turn_off_program_check()
{
    const std::optional<ServiceHandle> service = open_service(SERVICE_ALL_ACCESS);
    if (service) {
        stop(*service);
        if (const Account id = account()) { // it goes with the service
            forbid_reports(id.get());
        }
        if (!DeleteService(service->get()) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) {
            fail("can't remove the service of ICE");
        }
    }
    end_report_session(ReporterSettings{}.name_of_session); // if the service has crashed
    delete_from_protected_folder(name_of_program);
    return service.has_value();
}

} // namespace ice::platform
