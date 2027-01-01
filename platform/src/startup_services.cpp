// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/command_tricks.h"
#include "ice/platform/text.h"
#include "registry_key.h"
#include "startup_places.h"

#include <format>
#include <optional>
#include <utility>

namespace ice::platform {
namespace {

// The numbers for "Type" and "Start" in the registry.
constexpr std::uint32_t drivers = SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER |
                                  SERVICE_ADAPTER | SERVICE_RECOGNIZER_DRIVER;

// Names such as @%SystemRoot%\system32\x.dll,-100 stand for a text in that library. ICE doesn't
// load libraries of others, so those services only have their short name.
std::string name_of(const RegistryKey& service, const std::wstring& key)
{
    const std::wstring name = service.text(L"DisplayName");
    return to_safe_utf8(name.empty() || name.starts_with(L'@') ? key : name);
}

} // namespace

void read_services(const RegistryRoot& machine, StartupList& list)
{
    const std::wstring path = LR"(System\CurrentControlSet\Services)";
    bool is_denied = false;
    const std::optional<RegistryKey> services = RegistryKey::open(machine.key, path, &is_denied);
    if (!services) {
        list.unreadable.push_back(machine.name + '\\' + to_utf8(path));
        return;
    }
    for (const std::wstring& key : services->keys()) {
        bool is_secret = false;
        const std::optional<RegistryKey> service =
            RegistryKey::open(services->get(), key, &is_secret);
        const std::string place =
            std::format("{}\\{}\\{}", machine.name, to_utf8(path), to_safe_utf8(key));
        if (is_secret) {
            list.unreadable.push_back(place);
        }
        const std::optional<std::uint32_t> type = service ? service->number(L"Type") : std::nullopt;
        if (!type) {
            continue; // only some settings with the same name
        }
        const bool is_driver = (*type & drivers) != 0;
        const std::uint32_t start = service->number(L"Start").value_or(SERVICE_DEMAND_START);
        const std::wstring command = service->text(L"ImagePath");

        StartupEntry entry{.when = is_driver ? StartsWith::driver : StartsWith::windows,
                           .name = name_of(*service, key),
                           .place = place,
                           .command = to_utf8(command),
                           .is_on = start != SERVICE_DISABLED};
        if (is_driver) {
            std::optional file = machine.files.driver(
                command.empty() ? LR"(\SystemRoot\System32\drivers\)" + key + L".sys" : command);
            if (file) {
                entry.files.push_back(std::move(*file));
            }
        } else {
            entry.files = machine.files.files_of(entry.command);
            entry.tricks = tricks_in(entry.command);
        }
        // Many services are libraries that share a program of Windows.
        for (const wchar_t* const settings : {L"Parameters", L""}) {
            const std::optional<RegistryKey> below = RegistryKey::open(service->get(), settings);
            const std::wstring library = below ? below->text(L"ServiceDll") : std::wstring();
            if (!library.empty()) {
                entry.command += " [" + to_utf8(library) + ']';
                if (std::optional file = machine.files.library(library)) {
                    entry.files.push_back(std::move(*file));
                }
                break;
            }
        }
        add_entry(list, std::move(entry));

        // And this is what Windows starts if the service breaks.
        if (const std::wstring failure = service->text(L"FailureCommand"); !failure.empty()) {
            const std::string text = to_utf8(failure);
            add_entry(list, {.when = StartsWith::time_or_event,
                             .name = name_of(*service, key),
                             .place = place,
                             .command = text,
                             .files = machine.files.files_of(text),
                             .is_on = start != SERVICE_DISABLED,
                             .tricks = tricks_in(text)});
        }
    }
}

} // namespace ice::platform
