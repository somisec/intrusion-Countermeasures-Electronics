// SPDX-License-Identifier: GPL-3.0-or-later
#include "scripts_command.h"

#include "all_rights.h"

#include "ice/platform/background.h"
#include "ice/platform/script_check.h"

#include <string>
#include <string_view>

using ice::platform::ScriptCheck;

namespace {

constexpr std::string_view needs_another_processor =
    "ICE can't check scripts on a PC with an ARM processor yet.";
constexpr std::string_view needs_background =
    "ICE has to run in the background for that, and it doesn't. To start it, use: ice start";

void print_state()
{
    if (!ice::platform::can_check_scripts()) {
        print_line(stdout, needs_another_processor);
        return;
    }
    const ScriptCheck check = ice::platform::look_at_script_check(folder_of_ice());
    if (!check.is_on) {
        print_line(stdout, "ICE doesn't check scripts. To let Windows ask ICE before it runs one, "
                           "use: ice scripts on");
        return;
    }
    print_line(stdout, "Windows asks ICE before it runs a script, for example in PowerShell.");
    if (!check.is_up_to_date) {
        print_line(stdout, "The part of ICE that Windows uses for that comes from another version. "
                           "To replace it, use: ice scripts on");
    }
    if (check.needs_signature) {
        print_line(stdout, "But Windows is set to ignore every antivirus without a signature here, "
                           "and ICE doesn't have one yet. So it doesn't get any scripts.");
    }
    if (!ice::platform::is_running_in_background()) {
        print_line(stdout, needs_background);
    }
}

} // namespace

ExitCode scripts_command(Arguments arguments)
{
    if (arguments.empty()) {
        print_state();
        return ExitCode::ok;
    }
    const std::wstring word = arguments.next();
    if (!arguments.empty() || (word != L"on" && word != L"off")) {
        throw WrongUsage("scripts only knows on and off");
    }
    if (word == L"off") {
        const bool was_on = ice::platform::look_at_script_check(folder_of_ice()).is_on;
        with_all_rights(L"scripts off", [] { ice::platform::turn_off_script_check(); });
        print_line(stdout, was_on ? "Windows doesn't ask ICE about scripts anymore."
                                  : "ICE didn't check scripts, and that stays like this.");
        return ExitCode::ok;
    }
    with_all_rights(L"scripts on", [] { ice::platform::turn_on_script_check(folder_of_ice()); });
    print_line(stdout, "From now on, Windows asks ICE before it runs a script, for example in "
                       "PowerShell. A program that is already open only does that after you start "
                       "it again.");
    if (ice::platform::look_at_script_check(folder_of_ice()).needs_signature) {
        print_state();
    } else if (!ice::platform::is_running_in_background()) {
        print_line(stdout, needs_background);
    }
    return ExitCode::ok;
}

std::string about_scripts()
{
    if (!ice::platform::can_check_scripts()) {
        return std::string(needs_another_processor);
    }
    const ScriptCheck check = ice::platform::look_at_script_check(folder_of_ice());
    if (!check.is_on) {
        return "ICE can also check every script before Windows runs it. To turn that on, use: ice "
               "scripts on";
    }
    if (!check.is_up_to_date) {
        return "ICE also checks every script before Windows runs it, but with a part from another "
               "version. To replace it, use: ice scripts on";
    }
    return "ICE also checks every script before Windows runs it, for example in PowerShell.";
}

bool checks_scripts()
{
    return ice::platform::look_at_script_check(folder_of_ice()).is_on;
}
