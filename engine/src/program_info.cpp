// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/program_info.h"

namespace ice {

std::string_view to_string(Processor processor) noexcept
{
    switch (processor) {
    case Processor::x86:
        return "x86";
    case Processor::x64:
        return "x64";
    case Processor::arm:
        return "ARM";
    case Processor::arm64:
        return "ARM64";
    case Processor::other:
        break;
    }
    return "another processor";
}

std::string_view to_string(ProgramKind kind) noexcept
{
    switch (kind) {
    case ProgramKind::window:
        return "program with windows";
    case ProgramKind::terminal:
        return "program for the terminal";
    case ProgramKind::library:
        return "library (DLL)";
    case ProgramKind::driver:
        return "driver, or a program that Windows starts very early";
    case ProgramKind::firmware:
        return "program that runs before Windows";
    case ProgramKind::other:
        break;
    }
    return "another kind of program";
}

std::string_view to_string(ProgramProblem problem) noexcept
{
    switch (problem) {
    case ProgramProblem::file_ends_early:
        return "The file ends too early, so a part of the program is missing";
    case ProgramProblem::too_many_sections:
        return "It has so many sections that ICE doesn't show all of them";
    case ProgramProblem::imports_damaged:
        return "The list of the functions that it uses is damaged";
    case ProgramProblem::exports_damaged:
        return "The list of the functions that it offers is damaged";
    case ProgramProblem::too_many_functions:
        return "It has so many functions that ICE doesn't read all of them";
    case ProgramProblem::ignored_imports:
        return "It has a list of functions that Windows ignores, which could mislead a scanner";
    }
    return "Something is wrong with it";
}

} // namespace ice
