// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/program_info.h"

#include <cstdint>
#include <string>
#include <vector>

namespace ice {

// Something about a program that malware has far more often than other programs. None of these
// proves anything, because every one of them shows up in harmless programs as well.
enum class Sign : std::uint8_t {
    // Its real code is packed or encrypted, so nobody can read it in the file.
    random_code,
    random_dotnet, // the same for a program for .NET, where the pictures are next to the code
    random_data,
    changes_its_code,
    code_only_in_memory,
    packer,
    strange_start,
    strange_name,
    no_functions,
    few_functions,
    looks_up_functions,

    // It misleads programs that look into it.
    ignored_imports,
    damaged_imports,

    // What it is able to do.
    gets_into_programs,
    downloads_and_starts,
    spies,
    reads_passwords,
};
inline constexpr Sign last_sign = Sign::reads_passwords;

struct FoundSign {
    Sign sign = Sign::random_code;
    std::string detail; // such as the name of a section, or functions. Can be empty

    bool operator==(const FoundSign&) const = default;
};

// Every sign only once, in the order of the list above. This is part of the library with the
// parsers, because the worker does it. Points and explanations are in score.h.
[[nodiscard]] std::vector<FoundSign> find_signs(const ProgramInfo& program);

// Whether a sign can depend on the entropy of this section.
[[nodiscard]] bool needs_entropy(const ProgramSection& section, std::uint64_t size_of_sections);

// In the file, all of them together.
[[nodiscard]] std::uint64_t size_of_sections(const ProgramInfo& program);

} // namespace ice
