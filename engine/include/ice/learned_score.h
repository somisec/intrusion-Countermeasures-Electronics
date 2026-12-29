// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ice {

// What the learned model looks at.
enum class Topic : std::uint8_t {
    randomness, // of the bytes in its parts
    functions,  // that it uses
    form,       // the sections, and where the program starts
    size,
    build, // what the compiler has left in the headers
};
inline constexpr Topic last_topic = Topic::build;

struct Evidence {
    Topic topic = Topic::randomness;
    std::int32_t points = 0; // below 0 if it speaks for the program
    std::string detail;      // such as the names of functions

    bool operator==(const Evidence&) const = default;
};

// The answer of the learned model. From 100 points on, a program looks so much like malware that
// ICE warns about it. Most harmless programs are far below 0.
struct LearnedScore {
    std::int32_t points = 0;

    // All of it together has these points, and every topic is in there at most once. If the
    // program looks harmless, there is nothing to explain, and this is empty.
    std::vector<Evidence> evidence;

    bool operator==(const LearnedScore&) const = default;
};

} // namespace ice
