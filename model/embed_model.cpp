// SPDX-License-Identifier: GPL-3.0-or-later
//
// Builds the learned model into the program. CMake runs this during the build:
//
//     embed_model <output.cpp> <model.txt>
//
// It checks everything in the file, so that ICE can rely on it later. README.md in this folder
// explains what the lines in there mean.

#include "model_data.h"

#include "ice/program_properties.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <format>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {

template <typename Number> Number to_number(std::string_view text)
{
    Number number{};
    const auto [end, problem] = std::from_chars(text.data(), text.data() + text.size(), number);
    if (problem != std::errc() || end != text.data() + text.size()) {
        throw std::runtime_error(std::format("\"{}\" isn't a number that fits in here", text));
    }
    return number;
}

// Takes the next piece from a text such as "12.3:-105".
std::string_view take_until(std::string_view& text, char end)
{
    const std::size_t place = text.find(end);
    if (place == std::string_view::npos) {
        throw std::runtime_error(std::format("there should be a {} in \"{}\"", end, text));
    }
    const std::string_view piece = text.substr(0, place);
    text.remove_prefix(place + 1);
    return piece;
}

// Turns the file into C++ code, line by line.
class Model {
public:
    void add(const std::string& line)
    {
        std::istringstream words(line);
        std::string kind;
        words >> kind;
        if (kind.empty() || kind.starts_with('#')) {
            return;
        }
        if (kind == "warning_from") {
            std::string number;
            words >> number;
            warning_from_ = to_number<std::int32_t>(number);
        } else if (kind == "number") {
            add_number(words);
        } else if (const auto names = names_.find(kind); names != names_.end()) {
            add_name(words, names->second);
        } else if (kind == "tree") {
            add_tree(words, trees_);
        } else if (kind == "extra_tree") {
            add_tree(words, extra_trees_);
        } else {
            throw std::runtime_error(std::format("nobody knows what \"{}\" means", kind));
        }
        if (std::string rest; words >> rest) {
            throw std::runtime_error(std::format("\"{}\" is too much", rest));
        }
    }

    [[nodiscard]] std::string to_code() const
    {
        if (trees_.empty() || extra_trees_.empty() || warning_from_ <= 0) {
            throw std::runtime_error("there have to be trees of both kinds, and a limit above 0");
        }
        std::string code = "// Made by embed_model from a file in /model.\n"
                           "#include \"model_data.h\"\n\n"
                           "namespace ice {\n"
                           "namespace {\n\n";
        code += limits_ + '\n';
        code += std::format("constexpr ModelNumber numbers[] = {{\n{}}};\n\n", numbers_);
        for (const auto& [kind, names] : names_) {
            code += std::format("constexpr ModelName {}_names[] = {{\n", kind);
            for (const auto& [name, property] : names) {
                code += std::format("    {{\"{}\", {}}},\n", name, property);
            }
            code += "};\n\n";
        }
        code += "constexpr ModelNode nodes[] = {\n";
        for (const ice::ModelNode& node : nodes_) {
            code += std::format("    {{{}, {}, {}, {}}},\n", node.property, node.step, node.skip,
                                node.value);
        }
        code += "};\n\n" + to_code("trees", trees_) + to_code("extra_trees", extra_trees_);
        code += "} // namespace\n\n";
        code += std::format("const ModelData model_for_programs{{{}, numbers, function_names, "
                            "library_names, nodes, trees, extra_trees, {}}};\n\n",
                            steps_.size(), warning_from_);
        return code + "} // namespace ice\n";
    }

private:
    [[nodiscard]] static std::string to_code(std::string_view name,
                                             const std::vector<std::size_t>& trees)
    {
        std::string code = std::format("constexpr std::uint32_t {}[] = {{\n", name);
        for (const std::size_t tree : trees) {
            code += std::format("    {},\n", tree);
        }
        return code + "};\n\n";
    }

    void add_property(std::size_t limits)
    {
        if (steps_.size() == ice::ModelNode::leaf) {
            throw std::runtime_error("there are too many properties");
        }
        steps_.push_back(limits);
    }

    void add_number(std::istream& words)
    {
        std::string name;
        words >> name;
        const auto known = ice::number_properties();
        const auto place = std::ranges::find(known, name, &ice::NumberProperty::name);
        if (place == known.end()) {
            throw std::runtime_error(std::format("ICE has no number called \"{}\"", name));
        }
        std::vector<double> limits;
        for (std::string limit; words >> limit;) {
            limits.push_back(to_number<double>(limit));
        }
        const bool are_numbers =
            std::ranges::all_of(limits, [](double limit) { return std::isfinite(limit); });
        const bool are_sorted =
            std::ranges::adjacent_find(limits, std::greater_equal<>()) == limits.end();
        if (limits.empty() || limits.size() > most_limits || !are_numbers || !are_sorted) {
            throw std::runtime_error(std::format("the limits for {} make no sense", name));
        }
        std::string list;
        for (const double limit : limits) {
            list += std::format("{}{}", list.empty() ? "" : ", ", limit);
        }
        limits_ += std::format("constexpr double limits_{}[] = {{{}}};\n", steps_.size(), list);
        numbers_ += std::format("    {{{}, {}, limits_{}}},\n", place - known.begin(),
                                steps_.size(), steps_.size());
        add_property(limits.size());
    }

    void add_name(std::istream& words, std::map<std::string, std::size_t>& names)
    {
        std::string name;
        words >> name;
        const bool is_plain = std::ranges::all_of(
            name, [](char c) { return c > ' ' && c < 0x7F && c != '"' && c != '\\'; });
        if (name.empty() || !is_plain || !names.emplace(name, steps_.size()).second) {
            throw std::runtime_error(std::format("the name \"{}\" doesn't fit in here", name));
        }
        add_property(1);
    }

    // The nodes come one after the other, and right after a question comes everything that
    // follows for a small number.
    void add_tree(std::istream& words, std::vector<std::size_t>& trees)
    {
        trees.push_back(nodes_.size());
        std::vector<std::size_t> open; // questions that only have their way for a small number
        for (std::string word; words >> word;) {
            std::string_view text = word;
            ice::ModelNode node;
            if (text.starts_with('=')) {
                text.remove_prefix(1);
            } else {
                node.property = to_number<std::uint8_t>(take_until(text, '.'));
                node.step = to_number<std::uint8_t>(take_until(text, ':'));
                if (node.property >= steps_.size() || node.step >= steps_[node.property]) {
                    throw std::runtime_error(std::format("\"{}\" asks for too much", word));
                }
            }
            node.value = to_number<std::int16_t>(text);
            nodes_.push_back(node);
            if (node.property != ice::ModelNode::leaf) {
                open.push_back(nodes_.size() - 1);
                continue;
            }
            if (open.empty()) {
                return; // that was the last one
            }
            const std::size_t skip = nodes_.size() - open.back();
            if (skip > std::numeric_limits<std::uint16_t>::max()) {
                throw std::runtime_error("this tree is too large");
            }
            nodes_[open.back()].skip = static_cast<std::uint16_t>(skip);
            open.pop_back();
        }
        throw std::runtime_error("this tree isn't complete");
    }

    static constexpr std::size_t most_limits = std::numeric_limits<std::uint8_t>::max();

    std::vector<std::size_t> steps_; // for each property, how many limits it has
    std::string limits_;
    std::string numbers_;
    std::map<std::string, std::map<std::string, std::size_t>> names_{{"function", {}},
                                                                     {"library", {}}};
    std::vector<ice::ModelNode> nodes_;
    std::vector<std::size_t> trees_; // the first node of each
    std::vector<std::size_t> extra_trees_;
    std::int32_t warning_from_ = 0;
};

std::string to_code(const char* path)
{
    std::ifstream file(path);
    if (!file) {
        throw std::runtime_error(std::string("can't open ") + path);
    }
    Model model;
    std::size_t number = 0;
    for (std::string line; std::getline(file, line);) {
        ++number;
        try {
            model.add(line);
        } catch (const std::exception& problem) {
            throw std::runtime_error(std::format("{}, line {}: {}", path, number, problem.what()));
        }
    }
    return model.to_code();
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc != 3) {
            throw std::runtime_error("usage: embed_model <output.cpp> <model.txt>");
        }
        const std::string code = to_code(argv[2]);
        std::ofstream file(argv[1], std::ios::binary);
        file << code;
        if (!file.flush()) {
            throw std::runtime_error(std::string("can't write ") + argv[1]);
        }
        return 0;
    } catch (const std::exception& problem) {
        std::fprintf(stderr, "embed_model: error: %s\n", problem.what());
        return 1;
    }
}
