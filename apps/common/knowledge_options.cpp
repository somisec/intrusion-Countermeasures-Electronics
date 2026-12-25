// SPDX-License-Identifier: GPL-3.0-or-later
#include "knowledge_options.h"

#include "wording.h"

#include "ice/builtin_rules.h"
#include "ice/byte_io.h"
#include "ice/hash_list.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <system_error>
#include <utility>

using ice::platform::to_display;

namespace {

constexpr std::uintmax_t largest_rule_file = 16 * 1024 * 1024;

using Tell = std::function<void(const std::string&)>;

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

// The hash of the engine and of everything in the files with rules.
ice::Sha256Digest id_of(const std::vector<ice::RuleFile>& files, ice::Engine engine)
{
    ice::ByteWriter all;
    all.number32(static_cast<std::uint32_t>(engine));
    for (const ice::RuleFile& file : files) {
        all.number64(file.text.size()); // so nobody can move text from one file to the next
        all.bytes({reinterpret_cast<const std::uint8_t*>(file.text.data()), file.text.size()});
    }
    return ice::platform::hash_bytes(all.result());
}

void load_rules(const KnowledgeOptions& options, const Tell& tell, ice::Knowledge& knowledge)
{
    std::vector<ice::RuleFile> files;
    ice::CompiledRules families;
    if (options.builtin_rules) {
        files = ice::builtin_rules(options.engine);
        families = ice::family_rules();
        if (ice::has_yara_x && options.engine == ice::Engine::ice) {
            tell("ICE's own engine leaves out all rules that need YARA-X, and those are most of "
                 "them.");
        }
    }
    const std::size_t builtin = files.size();
    for (const std::filesystem::path& path : options.rule_files) {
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
        files.push_back({to_display(path.filename()),
                         {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()}});
    }

    knowledge.rules = ice::load_rules(files, options.engine, std::move(families));
    knowledge.rules_id = id_of(files, options.engine);
    for (std::size_t i = builtin; i < files.size(); ++i) {
        const auto rules = std::ranges::count(knowledge.rules->rules(), i, &ice::RuleInfo::file);
        tell(std::format("Loaded {} from {}.",
                         count(static_cast<std::uint64_t>(rules), "rule", "rules"), files[i].name));
    }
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
    load_rules(options, tell, knowledge);
    return knowledge;
}

ice::platform::TrustedFiles trusted_files()
{
    return ice::platform::TrustedFiles(ice::platform::user_data_folder() / L"trusted.txt");
}
