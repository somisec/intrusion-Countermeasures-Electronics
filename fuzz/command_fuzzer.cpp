// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random commands at the functions that take them apart. ICE does this outside of the
// sandbox, and everybody can write a command into the registry.
#include "ice/command_line.h"
#include "ice/command_tricks.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::string_view command(reinterpret_cast<const char*>(data), size);
    for (const ice::Command& way : ice::ways_to_read(command)) {
        if (way.program.empty() || command.find(way.program) == std::string_view::npos ||
            command.find(way.arguments) == std::string_view::npos) {
            std::abort();
        }
        static_cast<void>(ice::does_what_arguments_say(way.program));
    }
    for (const std::string& file : ice::possible_files(command)) {
        if (file.empty() || command.find(file) == std::string_view::npos) {
            std::abort();
        }
        static_cast<void>(ice::can_run(file));
    }
    for (const ice::RuleInfo& trick : ice::tricks_in(command)) {
        // The user gets to read this, and it can have a part of the command in it.
        if (trick.description.empty() || trick.description.size() > 600) {
            std::abort();
        }
    }
    return 0;
}
