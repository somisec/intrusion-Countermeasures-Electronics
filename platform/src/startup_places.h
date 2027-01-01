// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "file_finder.h"
#include "ice/platform/startup.h"

#include <windows.h>

#include <string>
#include <vector>

namespace ice::platform {

// Every function here reads one kind of place, and adds what it finds to the list. They don't throw
// if something is missing, because every PC is different.

// Where the settings of somebody are. The tests put other keys in the place of the real ones.
struct RegistryRoot {
    HKEY key = nullptr;
    std::string name; // such as HKLM, or HKCU for the current user
    FileFinder files;
    bool is_user = false;
};

// Adds an entry, after finding out whether it is only a command, and whether it is on another
// computer.
StartupEntry& add_entry(StartupList& list, StartupEntry entry);

// Run keys, and the many other places in the registry where there is a command or a library. `root`
// can be the same as `machine`.
void read_registry_places(const RegistryRoot& root, const RegistryRoot& machine, StartupList& list);

// Services and drivers. They are only in the settings of the PC.
void read_services(const RegistryRoot& machine, StartupList& list);

// Classes of a user that take the place of one for everybody. Windows looks for those first.
void read_replaced_classes(const RegistryRoot& user, const RegistryRoot& machine,
                           StartupList& list);

// The program of a class, which is a part of a program that others can use. `id` is its name in the
// registry, such as {0A29FF9E-...}.
[[nodiscard]] std::string command_of_class(const std::wstring& id, const RegistryRoot* user,
                                           const RegistryRoot& machine);

// Everything in a folder is a program, a script or a shortcut that starts at sign-in.
void read_startup_folder(const std::filesystem::path& folder, const RegistryRoot& root,
                         StartupList& list);

void read_tasks(const RegistryRoot& user, const RegistryRoot& machine, StartupList& list);
void read_wmi(const FileFinder& files, StartupList& list);

} // namespace ice::platform
