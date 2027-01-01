// SPDX-License-Identifier: GPL-3.0-or-later
#include "com.h"
#include "ice/command_tricks.h"
#include "ice/platform/text.h"
#include "startup_places.h"

#include <windows.h>
// These only work after windows.h.
#include <wbemidl.h>
#include <wrl/client.h>

#include <algorithm>
#include <string_view>
#include <utility>

namespace ice::platform {
namespace {

using Microsoft::WRL::ComPtr;

// With WMI, a program can wait for an event, such as "the PC is on for five minutes". There is a
// filter for the event, a consumer that does something, and a third part that connects the two.
constexpr const wchar_t* consumers = L"SELECT * FROM __EventConsumer";
constexpr const wchar_t* connections = L"SELECT * FROM __FilterToConsumerBinding";

constexpr LONG longest_wait = 30'000; // milliseconds

std::wstring text_in(IWbemClassObject& object, const wchar_t* name)
{
    VARIANT value{};
    std::wstring text;
    if (SUCCEEDED(object.Get(name, 0, &value, nullptr, nullptr)) && value.vt == VT_BSTR &&
        value.bstrVal != nullptr) {
        text.assign(value.bstrVal, SysStringLen(value.bstrVal));
    }
    VariantClear(&value);
    return text;
}

// Calls `use` for everything that fits. Gives false if Windows doesn't answer.
bool for_all(IWbemServices& services, const wchar_t* question, auto use)
{
    ComPtr<IEnumWbemClassObject> answers;
    if (FAILED(services.ExecQuery(ComText(L"WQL").get(), ComText(question).get(),
                                  WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr,
                                  &answers))) {
        return false;
    }
    while (true) {
        ComPtr<IWbemClassObject> object;
        ULONG count = 0;
        const HRESULT result = answers->Next(longest_wait, 1, &object, &count);
        if (result != WBEM_S_NO_ERROR || count == 0) {
            return result == WBEM_S_FALSE;
        }
        use(*object.Get());
    }
}

// Most consumers only write something down, and those are harmless.
std::wstring command_of(IWbemClassObject& consumer, std::wstring_view kind)
{
    if (kind == L"CommandLineEventConsumer") {
        const std::wstring command = text_in(consumer, L"CommandLineTemplate");
        const std::wstring program = text_in(consumer, L"ExecutablePath");
        return command.empty() || program.empty() ? command + program
                                                  : L'"' + program + L"\" " + command;
    }
    if (kind == L"ActiveScriptEventConsumer") {
        const std::wstring file = text_in(consumer, L"ScriptFileName");
        return file.empty() ? text_in(consumer, L"ScriptText") : file;
    }
    return {};
}

bool read_namespace(IWbemLocator& locator, const wchar_t* name, const FileFinder& files,
                    StartupList& list)
{
    ComPtr<IWbemServices> services;
    if (FAILED(locator.ConnectServer(ComText(name).get(), nullptr, nullptr, nullptr,
                                     WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr,
                                     &services)) ||
        FAILED(CoSetProxyBlanket(services.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                                 RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr,
                                 EOAC_NONE))) {
        return false;
    }
    std::vector<std::wstring> connected;
    const bool has_connections =
        for_all(*services.Get(), connections, [&connected](IWbemClassObject& connection) {
            connected.push_back(text_in(connection, L"Consumer"));
        });
    return for_all(*services.Get(), consumers, [&](IWbemClassObject& consumer) {
        const std::wstring command = command_of(consumer, text_in(consumer, L"__CLASS"));
        if (command.empty()) {
            return;
        }
        const std::string text = to_utf8(command);
        const std::wstring path = text_in(consumer, L"__RELPATH");
        add_entry(list, {.when = StartsWith::time_or_event,
                         .name = to_safe_utf8(text_in(consumer, L"Name")),
                         .place = "WMI, " + to_safe_utf8(std::wstring(name) + L':' + path),
                         .command = text,
                         .files = files.files_of(text),
                         .is_from_others = true,
                         .is_on = !has_connections ||
                                  std::ranges::any_of(connected,
                                                      [&path](const std::wstring& other) {
                                                          return other.find(path) !=
                                                                 std::wstring::npos;
                                                      }),
                         .tricks = tricks_in(text)});
    });
}

} // namespace

void read_wmi(const FileFinder& files, StartupList& list)
{
    ComPtr<IWbemLocator> locator;
    const bool has_wmi = SUCCEEDED(
        CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&locator)));
    for (const wchar_t* const name : {L"ROOT\\subscription", L"ROOT\\default"}) {
        if (!has_wmi || !read_namespace(*locator.Get(), name, files, list)) {
            list.unreadable.push_back("WMI, " + to_utf8(name));
        }
    }
}

} // namespace ice::platform
