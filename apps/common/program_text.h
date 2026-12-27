// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/program_info.h"
#include "ice/signature_info.h"

#include <string>

// Who has signed a file, and what that's worth. In one line, without a full stop at the end.
[[nodiscard]] std::string describe_signature(const ice::SignatureInfo& signature);

// What is inside a program, in several paragraphs without a line break at the end. With
// `show_functions`, it has the names of all the functions as well.
[[nodiscard]] std::string describe_program(const ice::ProgramInfo& program, bool show_functions);
