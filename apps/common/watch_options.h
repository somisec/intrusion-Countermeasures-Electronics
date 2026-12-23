// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"
#include "knowledge_options.h"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

// Which folders ICE should watch, and what it should know. `ice watch` and the program
// in the background have the same options for this.
struct WatchOptions {
    std::vector<std::filesystem::path> folders; // none means all folders of the user
    KnowledgeOptions knowledge;
};

// Reads a folder, or an option and the words that belong to it. Gives false if there is
// no such option.
[[nodiscard]] bool read_watch_option(std::wstring_view word, Arguments& arguments,
                                     WatchOptions& options);

// The words that lead to these options. All paths in them are complete, so they work in
// any folder.
[[nodiscard]] std::vector<std::wstring> to_words(const WatchOptions& options);

[[nodiscard]] std::vector<std::filesystem::path> folders_to_watch(const WatchOptions& options);
