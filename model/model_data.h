// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace ice {

// The learned model, the way it is inside the program. embed_model makes it during the build,
// from the text file in this folder.
//
// It's a few hundred decision trees. Each of them asks one question after the other, such as "is
// the code more random than 6.9?", and the answers lead to a leaf with a number. The number is
// above 0 if most programs that end up there are malware, and below 0 if most of them are
// harmless. All of these numbers together are the result.

// A question or a leaf. Every tree starts with its first question. Right after a question comes
// the way for a small number, and the way for a larger one is a few nodes further.
struct ModelNode {
    static constexpr std::uint8_t leaf = std::numeric_limits<std::uint8_t>::max();

    std::uint8_t property = leaf; // what the question is about
    std::uint8_t step = 0;        // the last one that is still small
    std::uint16_t skip = 0;       // from here to the way for a larger number
    std::int16_t value = 0;       // of a leaf. In a question, it's the average of what follows
};

// Most properties are a number, and the questions only know a few limits in it. So before it
// starts with the trees, ICE counts how many of these limits the number is above. That's its step.
struct ModelNumber {
    std::uint16_t number = 0; // the place in number_properties()
    std::uint8_t property = 0;
    std::span<const double> limits;
};

// The other properties have step 1 if the program uses something with this name, and 0 if not.
struct ModelName {
    std::string_view name;
    std::uint8_t property = 0;
};

struct ModelData {
    std::size_t property_count = 0;
    std::span<const ModelNumber> numbers;
    std::span<const ModelName> functions;
    std::span<const ModelName> libraries; // it's enough if a library starts like this
    std::span<const ModelNode> nodes;
    std::span<const std::uint32_t> trees; // where each of them starts

    // Anybody can read this model, and try to change a program until ICE likes it. So the trees
    // from above only ask for what is hard to change. These here ask for everything, and they
    // only count if they speak against a program.
    std::span<const std::uint32_t> extra_trees;

    std::int32_t warning_from = 0; // such a result is worth a warning
};

extern const ModelData model_for_programs;

} // namespace ice
