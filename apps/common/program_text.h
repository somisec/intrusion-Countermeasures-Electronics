// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/program_info.h"

#include <string>

// What is inside a program, in several paragraphs without a line break at the end. With
// `show_functions`, it has the names of all the functions as well.
[[nodiscard]] std::string describe_program(const ice::ProgramInfo& program, bool show_functions);
