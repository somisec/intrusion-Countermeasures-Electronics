// SPDX-License-Identifier: GPL-3.0-or-later
//
// Builds the rules into the program. CMake runs this during the build:
//
//     embed_rules <output.cpp> <rules.yar>...
//
// It also checks the rules, so a mistake in one of them stops the build.

#include "embedded_files.h"

#include "ice/rule_engine.h"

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

void embed(const std::filesystem::path& output, const std::vector<std::filesystem::path>& paths)
{
    std::string code = "// Made by embed_rules from the files in /rules.\n"
                       "#include \"embedded_files.h\"\n\n"
                       "#include <array>\n\n"
                       "namespace ice {\n"
                       "namespace {\n\n";
    std::string list;
    std::vector<ice::RuleFile> for_both;
    std::vector<ice::RuleFile> for_yara_x;

    for (std::size_t i = 0; i < paths.size(); ++i) {
        const ice::RuleFile file{paths[i].filename().string(), read_file(paths[i])};
        const bool needs_yara_x = paths[i].parent_path().filename() == "yara-x";
        for_yara_x.push_back(file);
        if (!needs_yara_x) {
            for_both.push_back(file);
        }

        std::vector<std::uint8_t> bytes(file.text.begin(), file.text.end());
        ice::scramble(bytes, ice::embedded_key, 0);
        code += std::format("constexpr std::array<std::uint8_t, {}> file_{}{{", bytes.size(), i);
        for (std::size_t k = 0; k < bytes.size(); ++k) {
            code += std::format("{}{:#04x},", k % 16 == 0 ? "\n    " : " ", bytes[k]);
        }
        code += "\n};\n\n";
        list +=
            std::format("    EmbeddedFile{{\"{}\", {}, file_{}}},\n", file.name, needs_yara_x, i);
    }
    check(for_both, ice::Engine::ice);
    if (ice::has_yara_x) {
        check(for_yara_x, ice::Engine::yara_x);
    }

    code += std::format("constexpr std::array<EmbeddedFile, {}> files{{\n{}}};\n\n", paths.size(),
                        list);
    code += "} // namespace\n\n"
            "const std::span<const EmbeddedFile> embedded_files = files;\n\n"
            "} // namespace ice\n";

    std::ofstream file(output, std::ios::binary);
    file << code;
    if (!file.flush()) {
        throw std::runtime_error("can't write " + output.string());
    }
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc < 3) {
            throw std::runtime_error("usage: embed_rules <output.cpp> <rules.yar>...");
        }
        embed(argv[1], {argv + 2, argv + argc});
        return 0;
    } catch (const std::exception& problem) {
        std::fprintf(stderr, "embed_rules: error: %s\n", problem.what());
        return 1;
    }
}
