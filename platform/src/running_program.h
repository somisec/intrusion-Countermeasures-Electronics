// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/program_news.h"
#include "unique_handle.h"

#include <optional>
#include <string>

namespace ice::platform {

// A program that runs right now, or has run a moment ago.
class RunningProgram {
public:
    // Gives nothing if it's gone. Windows can give its number to another program then, and this
    // never mixes them up.
    [[nodiscard]] static std::optional<RunningProgram> find(const ProgramStarted& program);

    // Everything that the program got as its command. Empty if Windows doesn't say.
    [[nodiscard]] std::wstring command() const;

    enum class End {
        done,
        was_over,    // it was faster
        not_allowed, // it has more rights than ICE
    };
    [[nodiscard]] End end() const;

private:
    explicit RunningProgram(UniqueHandle process) : process_(std::move(process)) {}

    [[nodiscard]] bool is_over() const;

    UniqueHandle process_;
};

} // namespace ice::platform
