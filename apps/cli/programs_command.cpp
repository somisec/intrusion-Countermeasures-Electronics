// SPDX-License-Identifier: GPL-3.0-or-later
#include "programs_command.h"

#include "all_rights.h"

#include "ice/platform/background.h"
#include "ice/platform/program_check.h"
#include "ice/platform/windows_error.h"

#include <format>
#include <string>
#include <string_view>

using ice::platform::ProgramCheck;

namespace {

constexpr std::string_view needs_background =
    "ICE has to run in the background for that, and it doesn't. To start it, use: ice start";

ProgramCheck look()
{
    return ice::platform::look_at_program_check(folder_of_ice());
}

// Empty if everything is fine.
std::string problem_with(const ProgramCheck& check)
{
    if (!check.is_running) {
        const std::string text = "The service that tells ICE about programs has stopped. To repair "
                                 "that, use: ice programs on";
        return check.error == 0
                   ? text
                   : ice::platform::WindowsError(text + ". The reason", check.error).what();
    }
    if (!check.is_up_to_date) {
        return "The service that tells ICE about programs comes from another version. To replace "
               "it, use: ice programs on";
    }
    return {};
}

void print_state()
{
    const ProgramCheck check = look();
    if (!check.is_on) {
        print_line(stdout, "ICE doesn't check programs when they start. To change that, use: ice "
                           "programs on");
        return;
    }
    print_line(stdout, "ICE checks every program as soon as it starts.");
    if (const std::string problem = problem_with(check); !problem.empty()) {
        print_line(stdout, problem);
    }
    if (!ice::platform::is_running_in_background()) {
        print_line(stdout, needs_background);
    }
}

} // namespace

ExitCode programs_command(Arguments arguments)
{
    if (arguments.empty()) {
        print_state();
        return ExitCode::ok;
    }
    const std::wstring word = arguments.next();
    if (!arguments.empty() || (word != L"on" && word != L"off")) {
        throw WrongUsage("programs only knows on and off");
    }
    if (word == L"off") {
        const bool was_on = look().is_on;
        with_all_rights(L"programs off", [] { ice::platform::turn_off_program_check(); });
        print_line(stdout, was_on ? "ICE doesn't check programs anymore when they start."
                                  : "ICE didn't check programs when they start, and that stays "
                                    "like this.");
        return ExitCode::ok;
    }
    with_all_rights(L"programs on", [] { ice::platform::turn_on_program_check(folder_of_ice()); });
    print_line(stdout, "From now on, ICE checks every program as soon as it starts. For that, a "
                       "small service of ICE starts together with Windows.");
    if (!ice::platform::is_running_in_background()) {
        print_line(stdout, needs_background);
    }
    return ExitCode::ok;
}

std::string about_programs()
{
    const ProgramCheck check = look();
    if (!check.is_on) {
        return "ICE can also check every program as soon as it starts. To turn that on, use: ice "
               "programs on";
    }
    const std::string problem = problem_with(check);
    return problem.empty() ? "ICE also checks every program as soon as it starts." : problem;
}

bool checks_programs()
{
    return look().is_on;
}
