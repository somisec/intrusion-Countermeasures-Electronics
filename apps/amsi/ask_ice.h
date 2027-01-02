// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <windows.h>
// This one only works after windows.h.
#include <amsi.h>

// Asks ICE in the background about a script, and gives true if it must not run.
//
// If ICE isn't running, this takes no time. If ICE doesn't answer, it takes a few seconds once, and
// then ICE gets no more questions from this program for a while.
[[nodiscard]] bool should_block(IAmsiStream& script);
