// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/platform/file_scan.h"
#include "ice/platform/startup.h"

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

// The texts for "ice startup", and for shortcuts.

// Something that Windows starts, with everything that ICE has found out about its files.
struct CheckedEntry {
    ice::platform::StartupEntry entry;
    std::vector<const ice::platform::FileDetails*> details; // for every file of the entry
};

// What the list leaves out.
struct LeftOut {
    std::size_t windows = 0; // only starts parts of Windows
    std::size_t drivers = 0; // from others, with a genuine signature
    std::size_t turned_off = 0;
    std::size_t missing = 0; // the program isn't there anymore
};

struct ListOptions {
    bool show_all = false;    // also what belongs to Windows, and what doesn't start
    bool show_places = false; // where every entry is, such as in which key of the registry
};

// Everything that Windows starts, in groups and with one line for every file. Empty if there is
// nothing to show.
[[nodiscard]] std::string startup_list(const std::vector<CheckedEntry>& entries,
                                       const ListOptions& options, LeftOut& left_out);

// Something strange about the entry itself, such as a scrambled command. Empty if there is nothing.
[[nodiscard]] std::string describe_tricks(const ice::platform::StartupEntry& entry);

// A line for under the name of a file: who starts it?
[[nodiscard]] std::string who_starts(const ice::platform::StartupEntry& entry);

// What a shortcut starts.
[[nodiscard]] std::string describe_shortcut(const ice::ShortcutInfo& shortcut);
