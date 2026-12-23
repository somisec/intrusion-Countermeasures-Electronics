// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"

#include "ice/knowledge.h"
#include "ice/platform/trusted_files.h"
#include "ice/rule_engine.h"

#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

// What ICE should know when it scans. A normal scan and the one in the background have
// the same options for this.
struct KnowledgeOptions {
    std::vector<std::filesystem::path> hash_files;
    std::vector<std::filesystem::path> rule_files;
    bool builtin_rules = true;
    ice::Engine engine = ice::default_engine;
};

// Reads one of these options, and the words that belong to it. Gives false if `word` is
// something else.
[[nodiscard]] bool read_knowledge_option(std::wstring_view word, Arguments& arguments,
                                         KnowledgeOptions& options);

// Loads all of it, except for the files that the user trusts. `tell` gets what the user
// should know, such as "Loaded 3 rules from my-rules.yar."
//
// Throws std::runtime_error if there is a problem with one of the files. Leaving it out
// would be a hole.
[[nodiscard]] ice::Knowledge load_knowledge(const KnowledgeOptions& options,
                                            const std::function<void(const std::string&)>& tell);

// The files that the current user trusts.
[[nodiscard]] ice::platform::TrustedFiles trusted_files();
