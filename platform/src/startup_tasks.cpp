// SPDX-License-Identifier: GPL-3.0-or-later
#include "com.h"
#include "ice/command_tricks.h"
#include "ice/platform/text.h"
#include "registry_key.h"
#include "startup_places.h"

#include <windows.h>
// These only work after windows.h.
#include <taskschd.h>
#include <wrl/client.h>

#include <algorithm>
#include <array>
#include <optional>
#include <string_view>
#include <utility>

namespace ice::platform {
namespace {

using Microsoft::WRL::ComPtr;

// Nobody puts folders into each other more often than that.
constexpr int most_folders_in_a_row = 20;

// Reads the scheduled tasks. If something is missing, such as the arguments of a program, Windows
// gives an error, and the text stays empty.
class TaskReader {
public:
    TaskReader(const RegistryRoot& user, const RegistryRoot& machine, StartupList& list)
        : user_(user), machine_(machine), list_(list)
    {
    }

    void read_folder(ITaskFolder& folder, int folders_around = 0)
    {
        ComPtr<IRegisteredTaskCollection> tasks;
        LONG count = 0;
        if (SUCCEEDED(folder.GetTasks(TASK_ENUM_HIDDEN, &tasks)) &&
            SUCCEEDED(tasks->get_Count(&count))) {
            for (LONG i = 1; i <= count; ++i) { // in COM, lists start with 1
                ComPtr<IRegisteredTask> task;
                if (SUCCEEDED(tasks->get_Item(to_variant(i), &task))) {
                    read_task(*task.Get());
                }
            }
        }
        ComPtr<ITaskFolderCollection> folders;
        if (folders_around < most_folders_in_a_row && SUCCEEDED(folder.GetFolders(0, &folders)) &&
            SUCCEEDED(folders->get_Count(&count))) {
            for (LONG i = 1; i <= count; ++i) {
                ComPtr<ITaskFolder> below;
                if (SUCCEEDED(folders->get_Item(to_variant(i), &below))) {
                    read_folder(*below.Get(), folders_around + 1);
                }
            }
        }
    }

private:
    static VARIANT to_variant(LONG number)
    {
        VARIANT variant{};
        variant.vt = VT_I4;
        variant.lVal = number;
        return variant;
    }

    void read_task(IRegisteredTask& task)
    {
        ComText path;
        task.get_Path(path.put());
        VARIANT_BOOL is_on = VARIANT_TRUE;
        task.get_Enabled(&is_on);
        ComPtr<ITaskDefinition> definition;
        ComPtr<IActionCollection> actions;
        LONG count = 0;
        if (FAILED(task.get_Definition(&definition)) || FAILED(definition->get_Actions(&actions)) ||
            FAILED(actions->get_Count(&count))) {
            list_.unreadable.push_back("the scheduled task " + to_safe_utf8(path.text()));
            return;
        }
        const StartsWith when = start_of(*definition.Get());
        const FileFinder& files =
            belongs_to_windows(*definition.Get()) ? machine_.files : user_.files;
        for (LONG i = 1; i <= count; ++i) {
            ComPtr<IAction> action;
            if (FAILED(actions->get_Item(i, &action))) {
                continue;
            }
            StartupEntry entry{.when = when,
                               .name = name_of(path.text()),
                               .place = "scheduled task " + to_safe_utf8(path.text()),
                               .is_from_others = !is_in_folder_of_microsoft(path.text()),
                               .is_on = is_on != VARIANT_FALSE};
            if (ComPtr<IExecAction> program; SUCCEEDED(action.As(&program))) {
                add_program(entry, *program.Get(), files);
            } else if (ComPtr<IComHandlerAction> handler; SUCCEEDED(action.As(&handler))) {
                add_class(entry, *handler.Get());
            } else {
                continue; // Windows doesn't support the other kinds anymore
            }
            add_entry(list_, std::move(entry));
        }
    }

    // The name without its folder. A task of Windows has the folder in front of it, because there
    // are names such as "Scheduled Start".
    static std::string name_of(const std::wstring& path)
    {
        return to_safe_utf8(path.substr(path.rfind(L'\\') + 1));
    }

    // Only administrators can put something in there.
    static bool is_in_folder_of_microsoft(const std::wstring& path)
    {
        constexpr std::wstring_view folder = LR"(\microsoft\)";
        return in_small_letters(std::wstring_view(path).substr(0, folder.size())) == folder;
    }

    static StartsWith start_of(ITaskDefinition& definition)
    {
        ComPtr<ITriggerCollection> triggers;
        LONG count = 0;
        if (FAILED(definition.get_Triggers(&triggers)) || FAILED(triggers->get_Count(&count))) {
            return StartsWith::time_or_event;
        }
        StartsWith when = StartsWith::time_or_event;
        for (LONG i = 1; i <= count; ++i) {
            ComPtr<ITrigger> trigger;
            TASK_TRIGGER_TYPE2 type = TASK_TRIGGER_EVENT;
            if (SUCCEEDED(triggers->get_Item(i, &trigger)) && SUCCEEDED(trigger->get_Type(&type))) {
                if (type == TASK_TRIGGER_LOGON) {
                    return StartsWith::sign_in;
                }
                if (type == TASK_TRIGGER_BOOT) {
                    when = StartsWith::windows;
                }
            }
        }
        return when;
    }

    // Whether it runs as Windows itself, and not as a user.
    static bool belongs_to_windows(ITaskDefinition& definition)
    {
        ComPtr<IPrincipal> owner;
        ComText id;
        if (FAILED(definition.get_Principal(&owner)) || FAILED(owner->get_UserId(id.put()))) {
            return false;
        }
        constexpr std::array<std::wstring_view, 6> accounts{
            L"SYSTEM", L"LOCAL SERVICE", L"NETWORK SERVICE", L"S-1-5-18", L"S-1-5-19", L"S-1-5-20"};
        return std::ranges::find(accounts, id.text()) != accounts.end();
    }

    static void add_program(StartupEntry& entry, IExecAction& action, const FileFinder& files)
    {
        ComText path;
        ComText arguments;
        ComText folder;
        action.get_Path(path.put());
        action.get_Arguments(arguments.put());
        action.get_WorkingDirectory(folder.put());
        std::wstring program = path.text();
        std::erase(program, L'"');
        const Command command{to_utf8(program), to_utf8(arguments.text())};
        const std::filesystem::path start = files.expand(folder.text());

        entry.command =
            command.program + (command.arguments.empty() ? "" : " ") + command.arguments;
        entry.files = files.files_of(command, start);
        entry.tricks = tricks_in('"' + command.program + "\" " + command.arguments);
    }

    void add_class(StartupEntry& entry, IComHandlerAction& action) const
    {
        ComText id;
        action.get_ClassId(id.put());
        entry.command = command_of_class(id.text(), &user_, machine_);
        entry.files = user_.files.files_of(entry.command);
        entry.tricks = tricks_in(entry.command);
        if (entry.command.empty()) {
            entry.command = to_safe_utf8(id.text());
        }
    }

    const RegistryRoot& user_;
    const RegistryRoot& machine_;
    StartupList& list_;
};

// Windows keeps its own list of tasks here. If a task has no security settings in there, Windows
// still runs it, but no program can see it anymore. Attackers delete them for that reason.
void find_hidden_tasks(const RegistryRoot& machine, const std::wstring& path, StartupList& list,
                       int depth = 0)
{
    const std::optional<RegistryKey> key = RegistryKey::open(machine.key, path);
    if (!key || depth > most_folders_in_a_row) {
        return;
    }
    if (!key->text(L"Id").empty() && !key->value(L"SD")) {
        const std::wstring name = path.substr(path.rfind(L'\\') + 1);
        add_entry(list, {.when = StartsWith::time_or_event,
                         .name = to_safe_utf8(name),
                         .place = machine.name + '\\' + to_safe_utf8(path),
                         .tricks = {{.name = "hidden_task",
                                     .description =
                                         "somebody has hidden this scheduled task, so that Windows "
                                         "runs it, but doesn't show it anywhere",
                                     .verdict = Verdict::suspicious}}});
    }
    for (const std::wstring& below : key->keys()) {
        find_hidden_tasks(machine, path + L'\\' + below, list, depth + 1);
    }
}

} // namespace

void read_tasks(const RegistryRoot& user, const RegistryRoot& machine, StartupList& list)
{
    const VARIANT nothing{}; // this PC, and this user
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> folder;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&service))) ||
        FAILED(service->Connect(nothing, nothing, nothing, nothing)) ||
        FAILED(service->GetFolder(ComText(L"\\").get(), &folder))) {
        list.unreadable.emplace_back("the scheduled tasks");
        return;
    }
    TaskReader(user, machine, list).read_folder(*folder.Get());
    find_hidden_tasks(
        machine, LR"(Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree)", list);
}

} // namespace ice::platform
