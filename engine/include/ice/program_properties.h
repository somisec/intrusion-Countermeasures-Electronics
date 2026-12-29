// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/learned_score.h"
#include "ice/program_info.h"

#include <cstddef>
#include <set>
#include <span>
#include <string>
#include <string_view>

namespace ice {

// The learned model only knows a program as a list of numbers. This is where they come from.
//
// For learning, model/train/properties.py works out the same numbers from the descriptions of
// millions of programs. So whoever changes something here has to change it over there as well,
// and train a new model. tests/compare-with-pefile.py checks that both agree.
class ProgramFacts {
public:
    // The program has to stay where it is.
    explicit ProgramFacts(const ProgramInfo& program);

    [[nodiscard]] const ProgramInfo& program() const noexcept { return *program_; }

    // Some sections are more interesting than others. Each of these is nullptr if there is none.
    [[nodiscard]] const ProgramSection* code() const noexcept { return code_; }
    [[nodiscard]] const ProgramSection* start() const noexcept { return start_; }
    [[nodiscard]] const ProgramSection* data() const noexcept { return data_; }
    [[nodiscard]] const ProgramSection* resources() const noexcept { return resources_; }

    // What it uses, every name only once. The functions come without the letter at the end of
    // CreateProcessA and CreateProcessW, and the libraries in small letters.
    [[nodiscard]] const std::set<std::string_view>& functions() const noexcept
    {
        return functions_;
    }
    [[nodiscard]] const std::set<std::string>& libraries() const noexcept { return libraries_; }

    [[nodiscard]] std::size_t function_count() const noexcept { return function_count_; }
    [[nodiscard]] std::size_t functions_by_number() const noexcept { return functions_by_number_; }
    [[nodiscard]] std::size_t library_count() const noexcept { return library_count_; }

private:
    const ProgramInfo* program_;
    const ProgramSection* code_ = nullptr; // the most random one with code
    const ProgramSection* start_ = nullptr;
    const ProgramSection* data_ = nullptr; // the largest one without code
    const ProgramSection* resources_ = nullptr;
    std::set<std::string_view> functions_;
    std::set<std::string> libraries_;
    std::size_t function_count_ = 0;
    std::size_t functions_by_number_ = 0;
    std::size_t library_count_ = 0;
};

// A number about a program. Its name is the one in the file with the model.
struct NumberProperty {
    std::string_view name;
    Topic topic = Topic::form;
    double (*value)(const ProgramFacts& facts) = nullptr;
};

[[nodiscard]] std::span<const NumberProperty> number_properties() noexcept;

} // namespace ice
