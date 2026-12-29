// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/learned_model.h"

#include "model_data.h"

#include "ice/program_properties.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ice {
namespace {

// Everything that the questions want to know about a program: the step of every property.
using Steps = std::vector<std::uint8_t>;

bool uses_library(const ProgramFacts& facts, std::string_view start_of_name)
{
    return std::ranges::any_of(facts.libraries(), [start_of_name](const std::string& library) {
        return library.starts_with(start_of_name);
    });
}

Steps steps_of(const ProgramFacts& facts, const ModelData& model)
{
    Steps steps(model.property_count);
    for (const ModelNumber& number : model.numbers) {
        // The model has learned from numbers with this precision.
        const auto value = static_cast<float>(number_properties()[number.number].value(facts));
        const auto limit = std::ranges::lower_bound(number.limits, value);
        steps[number.property] = static_cast<std::uint8_t>(limit - number.limits.begin());
    }
    for (const ModelName& name : model.functions) {
        steps[name.property] = facts.functions().contains(name.name) ? 1 : 0;
    }
    for (const ModelName& name : model.libraries) {
        steps[name.property] = uses_library(facts, name.name) ? 1 : 0;
    }
    return steps;
}

const ModelNode& next(const ModelNode& node, const Steps& steps)
{
    const std::size_t way = steps[node.property] <= node.step ? 1 : node.skip;
    return *(&node + way);
}

std::int32_t ask(const ModelData& model, std::span<const std::uint32_t> trees, const Steps& steps)
{
    std::int32_t result = 0;
    for (const std::uint32_t tree : trees) {
        const ModelNode* node = &model.nodes[tree];
        while (node->property != ModelNode::leaf) {
            node = &next(*node, steps);
        }
        result += node->value;
    }
    return result;
}

// Splits the result up among the properties. Every answer changes the average of what can still
// follow, and that's the share of the property that the question was about.
class Shares {
public:
    explicit Shares(const ModelData& model) : model_(model), of_property_(model.property_count) {}

    void add(std::span<const std::uint32_t> trees, const Steps& steps)
    {
        for (const std::uint32_t tree : trees) {
            const ModelNode* node = &model_.nodes[tree];
            rest_ += node->value;
            while (node->property != ModelNode::leaf) {
                const ModelNode* const after = &next(*node, steps);
                of_property_[node->property] += after->value - node->value;
                node = after;
            }
        }
    }

    [[nodiscard]] std::int32_t of(std::size_t property) const { return of_property_[property]; }

    [[nodiscard]] std::int32_t of(Topic topic) const
    {
        std::int32_t sum = 0;
        for (const ModelNumber& number : model_.numbers) {
            if (number_properties()[number.number].topic == topic) {
                sum += of(number.property);
            }
        }
        if (topic == Topic::functions) {
            for (const auto& names : {model_.functions, model_.libraries}) {
                for (const ModelName& name : names) {
                    sum += of(name.property);
                }
            }
        }
        return sum;
    }

    // The average before the first question. It's always close to 0.
    [[nodiscard]] std::int32_t rest() const { return rest_; }

private:
    const ModelData& model_;
    std::vector<std::int32_t> of_property_;
    std::int32_t rest_ = 0;
};

std::string join(const std::vector<std::string>& words)
{
    std::string text;
    for (const std::string& word : words) {
        text += text.empty() ? "" : ", ";
        text += word;
    }
    return text;
}

std::string count_text(std::size_t count, std::string_view one, std::string_view many)
{
    return std::format("{} {}", count, count == 1 ? one : many);
}

// Such as ".text: 7.98 of 8". Usually, one or two parts are enough to see why.
std::string describe_randomness(const ProgramFacts& facts)
{
    std::vector<std::pair<double, std::string>> parts;
    for (const ProgramSection* const section :
         {facts.code(), facts.start(), facts.data(), facts.resources()}) {
        if (section != nullptr && section->entropy) {
            parts.emplace_back(*section->entropy, section->name);
        }
    }
    if (facts.program().overlay_entropy) {
        parts.emplace_back(*facts.program().overlay_entropy, "after the end");
    }
    std::ranges::sort(parts, std::greater<>());
    const auto same = std::ranges::unique(parts);
    parts.erase(same.begin(), same.end());

    std::vector<std::string> texts;
    for (const auto& [entropy, name] : parts) {
        if (texts.size() == 3 || (!texts.empty() && entropy < 7)) {
            break;
        }
        texts.push_back(std::format("{}: {:.2f} of 8", name, entropy));
    }
    return join(texts);
}

// The names that speak against the program, and the most important ones first. If the functions
// speak for it, there is no point in naming any.
std::string describe_functions(const ProgramFacts& facts, const ModelData& model,
                               const Steps& steps, const Shares& shares)
{
    std::vector<std::pair<std::int32_t, std::string>> names;
    for (const ModelName& name : model.functions) {
        if (steps[name.property] != 0 && shares.of(name.property) > 0) {
            names.emplace_back(shares.of(name.property), name.name);
        }
    }
    std::ranges::sort(names, std::greater<>());
    std::vector<std::string> texts;
    for (const auto& [share, name] : names) {
        if (texts.size() < 3) {
            texts.push_back(name);
        }
    }
    if (texts.empty() || shares.of(Topic::functions) <= 0) {
        return std::format("{} from {}", facts.function_count(),
                           count_text(facts.library_count(), "library", "libraries"));
    }
    return join(texts);
}

std::string describe_form(const ProgramFacts& facts)
{
    std::string text = count_text(facts.program().sections.size(), "section", "sections");
    if (facts.start() != nullptr) {
        text += std::format(", and it starts in {}", facts.start()->name);
    }
    return text;
}

std::string describe_size(const ProgramFacts& facts)
{
    constexpr std::uint64_t kilobyte = 1024;
    return std::format("{} KB in the file, and {} KB in memory",
                       facts.program().file_size / kilobyte,
                       facts.program().memory_size / kilobyte);
}

std::string describe_build(const ProgramFacts& facts)
{
    const BuildInfo& build = facts.program().build;
    return std::format("linker {}.{}, for Windows {}.{}", build.linker.major, build.linker.minor,
                       build.subsystem.major, build.subsystem.minor);
}

std::string describe(Topic topic, const ProgramFacts& facts, const ModelData& model,
                     const Steps& steps, const Shares& shares)
{
    switch (topic) {
    case Topic::randomness:
        return describe_randomness(facts);
    case Topic::functions:
        return describe_functions(facts, model, steps, shares);
    case Topic::form:
        return describe_form(facts);
    case Topic::size:
        return describe_size(facts);
    case Topic::build:
        break;
    }
    return describe_build(facts);
}

// This never rounds up, so 100 points are always enough for a warning, and 99 never are.
std::int32_t to_points(std::int32_t share, const ModelData& model)
{
    return static_cast<std::int32_t>(std::int64_t{share} * 100 / model.warning_from);
}

} // namespace

LearnedScore ask_model(const ProgramInfo& program)
{
    const ModelData& model = model_for_programs;
    const ProgramFacts facts(program);
    const Steps steps = steps_of(facts, model);
    const std::int32_t extra = ask(model, model.extra_trees, steps);
    const std::int32_t result = ask(model, model.trees, steps) + std::max(extra, 0);

    LearnedScore score{.points = to_points(result, model), .evidence = {}};
    if (score.points <= 0) {
        return score;
    }

    Shares shares(model);
    shares.add(model.trees, steps);
    if (extra > 0) {
        shares.add(model.extra_trees, steps);
    }
    // Rounding must not change the sum. So every topic gets what is still missing after the ones
    // before it.
    std::int32_t sum = shares.rest();
    std::int32_t points = 0;
    for (int i = 0; i <= static_cast<int>(last_topic); ++i) {
        const auto topic = static_cast<Topic>(i);
        sum += shares.of(topic);
        const std::int32_t more = to_points(sum, model) - points;
        if (more != 0) {
            score.evidence.push_back({topic, more, describe(topic, facts, model, steps, shares)});
            points += more;
        }
    }
    return score;
}

} // namespace ice
