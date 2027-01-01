// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/rule_info.h"
#include "ice/shortcut_info.h"

#include <filesystem>
#include <string>
#include <vector>

namespace ice::platform {

// Most malware wants to survive a restart. So it writes itself into one of the places where Windows
// looks for programs to start. This finds everything in those places.

enum class StartsWith {
    sign_in,       // as soon as somebody signs in
    windows,       // together with Windows, such as a service
    driver,        // the same, but in the core of Windows
    time_or_event, // for example every day at noon
    program,       // as soon as another program starts, and mostly inside of it
};

struct StartupEntry {
    StartsWith when = StartsWith::sign_in;
    std::string name{};
    std::string place{};   // where it's written down, such as HKCU\Software\...\Run
    std::string command{}; // what it says there

    // Everything behind it that ICE has found, with the program first. Empty if there is nothing
    // that Windows could start.
    std::vector<std::filesystem::path> files{};

    // Windows itself normally writes nothing into this place, such as the startup folder. So if a
    // part of Windows starts from there, it does something for somebody else.
    bool is_from_others = false;

    // The program does whatever the command says, and there is no other file behind it. So it says
    // nothing that the program itself is harmless.
    bool is_only_a_command = false;

    // It starts something from another computer, or from a place that isn't a normal folder. ICE
    // never connects to another computer, so nobody has checked that.
    bool is_elsewhere = false;

    // There are no files, but the command names one in the folder of a user. Most likely, somebody
    // has deleted it. It can also be a command that Windows understands and ICE doesn't.
    bool names_a_lost_file = false;

    bool is_on = true; // the user can turn things off, for example in Task Manager

    // What is strange about the entry itself. What is in the files is another question.
    std::vector<RuleInfo> tricks{};
};

struct StartupList {
    std::vector<StartupEntry> entries;

    // Some places are only for administrators, or Windows has a problem with them.
    std::vector<std::string> unreadable;
};

// Windows itself starts several hundred things. This needs a few seconds, and it never changes
// anything.
[[nodiscard]] StartupList find_startup_entries();

// Whether this program runs as administrator. Without that, Windows doesn't show all of the
// scheduled tasks, and doesn't say so.
[[nodiscard]] bool sees_all_tasks();

// If one of the files is a shortcut, this adds what it starts to the entry.
void follow(const ShortcutInfo& shortcut, StartupEntry& entry);

// Whether a file is where Windows keeps its own programs, and whether Windows or an administrator
// has put it there. A copy in any other folder still has the genuine signature of Microsoft, and it
// can have a harmless name. Attackers use that to hide a program such as PowerShell.
[[nodiscard]] bool is_kept_by_windows(const std::filesystem::path& file);

// Malware likes names such as svchost.exe, because nobody wonders about them. If a file is called
// like a part of Windows, but isn't in the usual folder, this says so in plain words.
[[nodiscard]] std::string fake_name_of(const std::filesystem::path& file);

} // namespace ice::platform
