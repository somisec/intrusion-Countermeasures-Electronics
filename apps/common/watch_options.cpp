// SPDX-License-Identifier: GPL-3.0-or-later
#include "watch_options.h"

#include "ice/platform/paths.h"

bool read_watch_option(std::wstring_view word, Arguments& arguments, WatchOptions& options)
{
    if (word.starts_with(L"--")) {
        return read_knowledge_option(word, arguments, options.knowledge);
    }
    options.folders.push_back(to_path(word));
    return true;
}

std::vector<std::wstring> to_words(const WatchOptions& options)
{
    std::vector<std::wstring> words;
    const auto add_path = [&words](const std::filesystem::path& path) {
        words.push_back(std::filesystem::absolute(path).wstring());
    };
    for (const std::filesystem::path& folder : options.folders) {
        add_path(folder);
    }
    for (const std::filesystem::path& file : options.knowledge.hash_files) {
        words.emplace_back(L"--hashes");
        add_path(file);
    }
    for (const std::filesystem::path& file : options.knowledge.rule_files) {
        words.emplace_back(L"--rules");
        add_path(file);
    }
    if (!options.knowledge.builtin_rules) {
        words.emplace_back(L"--no-builtin-rules");
    }
    if (!options.knowledge.sandbox) {
        words.emplace_back(L"--no-sandbox");
    }
    words.emplace_back(L"--engine");
    words.emplace_back(options.knowledge.engine == ice::Engine::ice ? L"ice" : L"yara-x");
    return words;
}

std::vector<std::filesystem::path> folders_to_watch(const WatchOptions& options)
{
    return options.folders.empty() ? ice::platform::user_folders() : options.folders;
}
