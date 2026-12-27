// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/contents.h"
#include "ice/program_info.h"

#include <cstddef>
#include <cstdint>

namespace ice {

// Somebody can make a small file that keeps a parser busy for hours, or fills its memory. So
// there is an end to everything. Normal programs stay far below all of this.
struct ProgramLimits {
    std::size_t sections = 2048; // in the result. It looks for the lists in all of them

    // For the functions that a program uses, and once more for those that it offers.
    std::size_t functions = 65'536;
    std::size_t text = 2 * 1024 * 1024; // all of their names together

    // How often it gets a piece of the file for all of these lists.
    std::size_t reads = 8192;

    // How much it reads for the entropy. If a section is larger than this, it takes pieces
    // from all over it.
    std::uint64_t measured_per_section = 1024 * 1024;
    std::uint64_t measured = 256 * 1024 * 1024;

    // Measuring takes most of the time. A scan can do without everything that no sign needs.
    bool measure_everything = true;
};

// Reads the inside of a Windows program. If a part of it is damaged, the result has everything
// else, and says what the problem is.
//
// Throws DamagedData if this isn't a Windows program at all, or if there's not enough left of
// it. Only the worker in the sandbox may use this, because it reads whatever is in the file.
[[nodiscard]] ProgramInfo read_program(Contents& contents, const ProgramLimits& limits = {});

} // namespace ice
