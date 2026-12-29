// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/learned_score.h"
#include "ice/program_info.h"

namespace ice {

// Asks the learned model how much a program looks like malware. The model knows millions of
// programs, but only their numbers. docs/learned-model.md explains it.
//
// It doesn't know programs for .NET, because those are built in a different way.
[[nodiscard]] LearnedScore ask_model(const ProgramInfo& program);

} // namespace ice
