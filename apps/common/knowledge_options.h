// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arguments.h"

#include "ice/knowledge.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/trusted_files.h"
#include "ice/rule_info.h"

#include <filesystem>
#include <functional>
#include <memory>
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
    bool sandbox = true;
};

// Gets what the user should know, such as "Loaded 3 rules from my-rules.yar."
using Tell = std::function<void(const std::string&)>;

// Reads one of these options, and the words that belong to it. Gives false if `word` is
// something else.
[[nodiscard]] bool read_knowledge_option(std::wstring_view word, Arguments& arguments,
                                         KnowledgeOptions& options);

// Loads the lists of malware. Throws std::runtime_error if there is a problem with one of the
// files. Leaving it out would be a hole.
[[nodiscard]] ice::Knowledge load_knowledge(const KnowledgeOptions& options, const Tell& tell);

// What the worker should do with these options. It gets the text of every file with rules.
// Throws std::runtime_error if one of them can't be read.
[[nodiscard]] ice::platform::WorkerSettings to_worker_settings(const KnowledgeOptions& options,
                                                               const Tell& tell);

// Starts the worker, and tells the user how many rules it has loaded. If there is a mistake in
// one of them, this throws ice::platform::NoWorker with an explanation.
[[nodiscard]] std::shared_ptr<ice::platform::ScanWorker>
start_worker(ice::platform::ScanWorkers& workers, const Tell& tell);

// The files that the current user trusts.
[[nodiscard]] ice::platform::TrustedFiles trusted_files();
