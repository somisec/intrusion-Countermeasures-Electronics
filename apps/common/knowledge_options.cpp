// SPDX-License-Identifier: GPL-3.0-or-later
#include "knowledge_options.h"

#include "wording.h"

#include "ice/hash_list.h"
#include "ice/platform/paths.h"

#include <cstddef>
#include <cstdint>
#include <format>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <system_error>

using ice::platform::to_display;

namespace {

constexpr std::uintmax_t largest_rule_file = 16 * 1024 * 1024;

ice::Engine to_engine(std::wstring_view name)
{
    if (name == L"ice") {
        return ice::Engine::ice;
    }
    if (name == L"yara-x") {
        return ice::Engine::yara_x;
    }
    throw WrongUsage("--engine needs a name: ice or yara-x");
}

std::vector<ice::HashList> load_hash_lists(const std::vector<std::filesystem::path>& files,
                                           const Tell& tell)
{
    std::vector<ice::HashList> lists;
    lists.push_back(ice::eicar_test_list());

    for (const std::filesystem::path& file : files) {
        std::ifstream input(file, std::ios::binary);
        if (!input) {
            throw std::runtime_error(std::format("can't open the hash list {}", to_display(file)));
        }
        const ice::HashList& list =
            lists.emplace_back(ice::read_hash_list(input, to_display(file.filename())));
        tell(std::format("Loaded {} from {}.", count(list.size(), "hash", "hashes"), list.name()));
    }
    return lists;
}

ice::RuleFile read_rule_file(const std::filesystem::path& path)
{
    // Reading a huge file by mistake would fill the memory.
    std::error_code error;
    const std::uintmax_t size = std::filesystem::file_size(path, error);
    std::ifstream file(path, std::ios::binary);
    if (error || !file) {
        throw std::runtime_error(std::format("can't open the rules in {}", to_display(path)));
    }
    if (size > largest_rule_file) {
        throw std::runtime_error(
            std::format("{} is too large for a file with rules", to_display(path)));
    }
    return {to_display(path.filename()),
            {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()}};
}

} // namespace

bool read_knowledge_option(std::wstring_view word, Arguments& arguments, KnowledgeOptions& options)
{
    if (word == L"--hashes") {
        options.hash_files.push_back(to_path(arguments.value("--hashes needs a file")));
    } else if (word == L"--rules") {
        options.rule_files.push_back(to_path(arguments.value("--rules needs a file")));
    } else if (word == L"--no-builtin-rules") {
        options.builtin_rules = false;
    } else if (word == L"--no-sandbox") {
        options.sandbox = false;
    } else if (word == L"--engine") {
        options.engine = to_engine(arguments.value("--engine needs a name: ice or yara-x"));
    } else {
        return false;
    }
    return true;
}

ice::Knowledge load_knowledge(const KnowledgeOptions& options, const Tell& tell)
{
    ice::Knowledge knowledge;
    knowledge.malware = load_hash_lists(options.hash_files, tell);
    return knowledge;
}

ice::platform::WorkerSettings to_worker_settings(const KnowledgeOptions& options, const Tell& tell)
{
    ice::platform::WorkerSettings settings;
    settings.sandbox = options.sandbox;
    settings.engine = options.engine;
    settings.builtin_rules = options.builtin_rules;
    for (const std::filesystem::path& path : options.rule_files) {
        settings.rule_files.push_back(read_rule_file(path));
    }
    if (!options.sandbox) {
        tell("Careful: without the sandbox, a file that attacks ICE can do everything that you "
             "can do on this PC.");
    }
    if (options.builtin_rules && ice::has_yara_x && options.engine == ice::Engine::ice) {
        tell("ICE's own engine leaves out all rules that need YARA-X, and those are most of "
             "them.");
    }
    return settings;
}

std::shared_ptr<ice::platform::ScanWorker> start_worker(ice::platform::ScanWorkers& workers,
                                                        const Tell& tell)
{
    std::shared_ptr<ice::platform::ScanWorker> worker = workers.shared();
    const std::vector<ice::RuleFile>& files = workers.settings().rule_files;
    for (std::size_t i = 0; i < files.size(); ++i) {
        tell(std::format("Loaded {} from {}.", count(worker->rule_count().at(i), "rule", "rules"),
                         files[i].name));
    }
    return worker;
}

ice::platform::TrustedFiles trusted_files()
{
    return ice::platform::TrustedFiles(ice::platform::user_data_folder() / L"trusted.txt");
}
