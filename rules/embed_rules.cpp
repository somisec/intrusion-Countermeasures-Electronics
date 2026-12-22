// SPDX-License-Identifier: GPL-3.0-or-later
//
// Builds the rules into the program. CMake runs this during the build:
//
//     embed_rules <output.cpp> <rules.yar>...
//
// It also checks the rules, so a mistake in one of them stops the build.

#include "embedded_files.h"

#include "ice/rule_parser.h"
#include "ice/rule_set.h"

#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::vector<std::uint8_t> read_file(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("can't open " + path.string());
    }
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

void embed(const std::filesystem::path& output, const std::vector<std::filesystem::path>& files)
{
    std::string code = "// Made by embed_rules from the files in /rules.\n"
                       "#include \"embedded_files.h\"\n\n"
                       "#include <array>\n\n"
                       "namespace ice {\n"
                       "namespace {\n\n";
    std::string list;
    std::vector<ice::Rule> all;

    for (std::size_t i = 0; i < files.size(); ++i) {
        const std::string name = files[i].filename().string();
        std::vector<std::uint8_t> bytes = read_file(files[i]);
        for (ice::Rule& rule : ice::parse_rules(std::string(bytes.begin(), bytes.end()), name)) {
            if (rule.description.empty()) {
                throw std::runtime_error(name + ": " + rule.name + " needs a description");
            }
            all.push_back(std::move(rule));
        }

        ice::scramble(bytes, ice::embedded_key, 0);
        code += std::format("constexpr std::array<std::uint8_t, {}> file_{}{{", bytes.size(), i);
        for (std::size_t k = 0; k < bytes.size(); ++k) {
            code += std::format("{}{:#04x},", k % 16 == 0 ? "\n    " : " ", bytes[k]);
        }
        code += "\n};\n\n";
        list += std::format("    EmbeddedFile{{\"{}\", file_{}}},\n", name, i);
    }
    static_cast<void>(ice::RuleSet(std::move(all))); // complains about two equal names

    code += std::format("constexpr std::array<EmbeddedFile, {}> files{{\n{}}};\n\n", files.size(),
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
