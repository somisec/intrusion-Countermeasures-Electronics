// SPDX-License-Identifier: GPL-3.0-or-later
#include "trust_command.h"

#include "knowledge_options.h"
#include "wording.h"

#include "ice/platform/paths.h"

#include <cstddef>
#include <filesystem>
#include <format>
#include <stdexcept>
#include <system_error>

using ice::platform::to_display;
using ice::platform::TrustedFiles;

ExitCode trust_command(Arguments arguments)
{
    TrustedFiles trusted = trusted_files();

    if (arguments.empty()) {
        const std::size_t number = trusted.read().size();
        if (number == 0) {
            print_line(stdout, "You haven't marked any file as trusted.");
        } else {
            print_line(stdout,
                       std::format("You trust {}. To stop trusting one, delete its two "
                                   "lines in this list:\n{}",
                                   count(number, "file", "files"), to_display(trusted.list())));
        }
        return ExitCode::ok;
    }

    const std::filesystem::path path = ice::platform::to_long_path(arguments.next());
    if (!arguments.empty()) {
        throw WrongUsage("trust needs one file. Put quotes around a path with spaces");
    }
    std::error_code ignored; // if this check fails, add() reports the real problem
    if (std::filesystem::is_directory(path, ignored)) {
        throw std::runtime_error(std::format("{} is a folder. ICE only trusts single files, "
                                             "because anything could be put in a folder later",
                                             to_display(path)));
    }
    if (trusted.add(path)) {
        print_line(stdout, std::format("ICE won't report {} anymore. If its contents change, ICE "
                                       "checks it again.",
                                       to_display(path)));
    } else {
        print_line(stdout, "You already trust this file.");
    }
    return ExitCode::ok;
}
