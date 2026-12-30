// SPDX-License-Identifier: GPL-3.0-or-later
//
// Builds the rules into the program. CMake runs this during the build:
//
//     embed_rules <output.cpp> <rules.yar>... [--families <rules.yar>...]
//
// It also checks the rules, so a mistake in one of them stops the build. The rules for
// malware families are so many that it also compiles them.

#include "embedded_files.h"

#include "ice/rule_engine.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::string read_file(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("can't open " + path.string());
    }
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

void check(const std::vector<ice::RuleFile>& files, ice::Engine engine)
{
    const std::unique_ptr<const ice::RuleEngine> rules = ice::load_rules(files, engine);
    std::set<std::string> names;
    for (const ice::RuleInfo& rule : rules->rules()) {
        if (rule.description.empty()) {
            throw std::runtime_error(files[rule.file].name + ": " + rule.name +
                                     " needs a description");
        }
        if (!names.insert(rule.name).second) {
            throw std::runtime_error("there are two rules called " + rule.name);
        }
    }
}

// Writes disguised bytes as an array of texts. A compiler gets through a long text much
// faster than through a list of millions of numbers.
std::string to_code(std::string_view name, std::vector<std::uint8_t> bytes)
{
    constexpr std::size_t bytes_in_a_text = 1024;
    std::ranges::transform(bytes, bytes.begin(), ice::disguise);

    std::string code = std::format("constexpr std::string_view {}[] = {{\n", name);
    for (std::size_t i = 0; i < bytes.size(); i += bytes_in_a_text) {
        code += "    \"";
        const std::size_t end = std::min(bytes.size(), i + bytes_in_a_text);
        for (std::size_t k = i; k < end; ++k) {
            code += std::format("\\{:03o}", bytes[k]);
        }
        code += "\"sv,\n";
    }
    return code + "};\n\n";
}

struct Paths {
    std::vector<std::filesystem::path> rules;
    std::vector<std::filesystem::path> families;
};

std::string embed(const Paths& paths)
{
    std::string code = "// Made by embed_rules from the files in /rules and /third_party.\n"
                       "#include \"embedded_files.h\"\n\n"
                       "namespace ice {\n"
                       "namespace {\n\n"
                       "using namespace std::string_view_literals;\n\n";
    std::string list;
    std::vector<ice::RuleFile> for_both;
    std::vector<ice::RuleFile> for_yara_x;

    for (std::size_t i = 0; i < paths.rules.size(); ++i) {
        const std::filesystem::path& path = paths.rules[i];
        const ice::RuleFile file{path.filename().string(), read_file(path)};
        const bool needs_yara_x = path.parent_path().filename() == "yara-x";
        for_yara_x.push_back(file);
        if (!needs_yara_x) {
            for_both.push_back(file);
        }
        code += to_code(std::format("file_{}", i), {file.text.begin(), file.text.end()});
        list += std::format("    {{\"{}\"sv, {}, file_{}}},\n", file.name, needs_yara_x, i);
    }
    check(for_both, ice::Engine::ice);
    if (ice::has_yara_x) {
        check(for_yara_x, ice::Engine::yara_x);
    }

    std::vector<ice::RuleFile> families;
    for (const std::filesystem::path& path : paths.families) {
        families.push_back({path.filename().string(), read_file(path)});
    }
    if (!families.empty()) {
        check(families, ice::Engine::yara_x);
        code += to_code("families", ice::compile_rules(families));
    }

    code += "constexpr EmbeddedFile files[] = {\n" + list + "};\n\n";
    code += "} // namespace\n\n"
            "const std::span<const EmbeddedFile> embedded_files = files;\n";
    code += std::format("const EmbeddedBytes embedded_families{};\n\n",
                        families.empty() ? "" : " = families");
    return code + "} // namespace ice\n";
}

} // namespace

int main(int argc, char** argv)
{
    try {
        Paths paths;
        std::vector<std::filesystem::path>* list = &paths.rules;
        for (int i = 2; i < argc; ++i) {
            if (argv[i] == std::string_view("--families")) {
                list = &paths.families;
            } else {
                list->push_back(argv[i]);
            }
        }
        if (paths.rules.empty()) {
            throw std::runtime_error(
                "usage: embed_rules <output.cpp> <rules.yar>... [--families <rules.yar>...]");
        }
        std::ofstream file(argv[1], std::ios::binary);
        file << embed(paths);
        if (!file.flush()) {
            throw std::runtime_error(std::string("can't write ") + argv[1]);
        }
        return 0;
    } catch (const std::exception& problem) {
        std::fprintf(stderr, "embed_rules: error: %s\n", problem.what());
        return 1;
    }
}
