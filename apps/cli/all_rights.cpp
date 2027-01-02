// SPDX-License-Identifier: GPL-3.0-or-later
#include "all_rights.h"

#include "cli.h"

#include "ice/platform/background.h"
#include "ice/platform/text.h"

#include <cstdint>
#include <cstdio>
#include <format>
#include <optional>
#include <stdexcept>

void with_all_rights(const std::wstring& command, const std::function<void()>& work)
{
    if (ice::platform::has_all_rights()) {
        work();
        return;
    }
    print_line(stdout, "This changes something for the whole PC, so Windows asks for your "
                       "permission now.");
    std::fflush(stdout);
    const std::optional<std::uint32_t> code = ice::platform::run_again_as_administrator(command);
    if (!code) {
        throw std::runtime_error("without your permission, nothing has changed");
    }
    if (*code != 0) {
        throw std::runtime_error(std::format("that didn't work. To see why, open PowerShell as "
                                             "administrator and use: ice {}",
                                             ice::platform::to_utf8(command)));
    }
}

std::filesystem::path folder_of_ice()
{
    return ice::platform::path_of_this_program().parent_path();
}
