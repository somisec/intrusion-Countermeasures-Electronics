// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/program_info.h"
#include "ice/scan_messages.h"

#include <cstdint>
#include <limits>

// Every part of these has something in it, so a message about them has everything that there can
// be.
[[nodiscard]] inline ice::ProgramInfo example_program()
{
    ice::ProgramInfo program;
    program.processor = ice::Processor::arm64;
    program.kind = ice::ProgramKind::library;
    program.is_64_bit = true;
    program.is_dotnet = true;
    program.is_python = true;
    program.date = 1'700'000'000;
    program.entry_point = 0x1234;
    program.memory_size = 0xFFFF'FFFF;
    program.memory_step = 4096;
    program.list_sizes = {1, 0, 0xFFFF'FFFF};
    program.sections = {{.name = ".text",
                         .in_file = {1024, 2048},
                         .address = 4096,
                         .memory_size = 2000,
                         .can_read = true,
                         .can_run = true,
                         .entropy = 6.5},
                        {.name = ".bss",
                         .in_file = {},
                         .memory_size = 0xFFFF'FFFF,
                         .can_write = true,
                         .entropy = {}}};
    program.imports = {{"KERNEL32.dll", false, {{"ReadFile", 0}, {"", 65'535}}},
                       {"USER32.dll", true, {}}};
    program.exports = {{"one", 1, ""}, {"", 70'000, "NTDLL.two"}};
    program.own_name = "own.dll";
    program.signature = {5000, 6000};
    program.symbols = {1, std::numeric_limits<std::uint64_t>::max()};
    program.overlay = {7000, 8000};
    program.overlay_entropy = 8.0;
    program.problems = {ice::ProgramProblem::file_ends_early,
                        ice::ProgramProblem::too_many_functions};
    return program;
}

[[nodiscard]] inline ice::FileReport example_report()
{
    ice::FileReport report;
    report.hash.fill(0xAB);
    report.type = ice::FileType::windows_program;
    report.is_archive = true;
    report.rules_left_out = true;
    report.matches = {{.name = "one", .description = "ett", .verdict = ice::Verdict::suspicious},
                      {.name = "two",
                       .description = "två ord",
                       .verdict = ice::Verdict::malicious,
                       .is_about_scripts = true}};
    report.problem = "a problem";
    report.signs = {{ice::Sign::random_code, ".text"}, {ice::Sign::no_resources, ""}};
    report.learned = {.points = 70,
                      .evidence = {{ice::Topic::randomness, 100, ".text: 7.98 of 8"},
                                   {ice::Topic::functions, 0, ""},
                                   {ice::Topic::build, -30, "linker 14.36"}}};
    report.has_signature = true;
    report.program = example_program();
    report.program_problem = "another problem";
    report.archive_problems = {ice::ArchiveProblem::list_damaged, ice::ArchiveProblem::too_much};
    return report;
}

[[nodiscard]] inline ice::FileReport example_report_about_a_shortcut()
{
    ice::FileReport report;
    report.type = ice::FileType::shortcut;
    report.shortcut = {.targets = {"C:\\one.exe", "%windir%\\två.exe"},
                       .relative_target = "..\\one.exe",
                       .arguments = "-x \"y z\"",
                       .extra_bytes = 0x1'0000'0000};
    return report;
}
