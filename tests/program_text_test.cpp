// SPDX-License-Identifier: GPL-3.0-or-later
#include "program_text.h"

#include <gtest/gtest.h>

#include <string>

namespace {

ice::ProgramInfo example()
{
    ice::ProgramInfo program;
    program.processor = ice::Processor::x64;
    program.kind = ice::ProgramKind::window;
    program.is_64_bit = true;
    program.date = 1'700'000'000;
    program.entry_point = 0x1234;
    program.sections = {{.name = ".text",
                         .in_file = {1024, 1536},
                         .address = 0x1000,
                         .memory_size = 1500,
                         .can_read = true,
                         .can_run = true,
                         .entropy = 6.256},
                        {.name = ".bss",
                         .in_file = {},
                         .address = 0x2000,
                         .memory_size = 5'000'000,
                         .entropy = {}}};
    program.imports = {{"KERNEL32.dll", false, {{"ReadFile", 0}, {"WriteFile", 0}}},
                       {"WS2_32.dll", true, {{"", 23}}}};
    return program;
}

void expect_text(const std::string& text, const std::string& part)
{
    EXPECT_NE(text.find(part), std::string::npos) << part << "\nis not in\n" << text;
}

TEST(DescribeProgram, SaysTheMostImportantThingsFirst)
{
    const std::string text = describe_program(example(), false);
    EXPECT_TRUE(text.starts_with("Inside, it's a program with windows, for x64 processors "
                                 "(64-bit).\n"));
    expect_text(text, "It says that it's from 2023-11-14.");
    expect_text(text, "It starts at address 0x1234, in .text.");
    EXPECT_EQ(text.find("wrong"), std::string::npos);
    EXPECT_EQ(text.find("Python"), std::string::npos);
}

TEST(DescribeProgram, SaysThatTheRealProgramIsInPython)
{
    ice::ProgramInfo program = example();
    program.is_python = true;
    expect_text(describe_program(program, false), "\n    It only starts a program in Python. ");
}

TEST(DescribeSignature, SaysWhatItIsWorth)
{
    using State = ice::SignatureInfo::State;
    EXPECT_TRUE(describe_signature({}).starts_with("none. "));
    EXPECT_EQ(describe_signature({State::genuine, "Mozilla Corporation", false}),
              "genuine. It's signed by Mozilla Corporation, and nobody has changed it since");
    EXPECT_EQ(describe_signature({State::genuine, "Microsoft Windows", true}),
              "genuine. It's signed by Microsoft Windows as a part of Windows, and nobody has "
              "changed it since");
    EXPECT_TRUE(
        describe_signature({State::changed, "Mozilla Corporation", false})
            .starts_with("wrong. Somebody has changed the file since Mozilla Corporation "));
    EXPECT_TRUE(describe_signature({State::not_trusted, "Microsoft Windows", false})
                    .starts_with("doubtful. It says that it's from Microsoft Windows, but "));
    EXPECT_NE(describe_signature({State::not_trusted, "", false}).find("somebody without a name"),
              std::string::npos);
}

TEST(DescribeProgram, HasATableOfTheSections)
{
    const std::string text = describe_program(example(), false);
    expect_text(text, "    Section     In the file    In memory  Entropy  Windows can\n"
                      "    .text            1.5 KB       1.5 KB     6.26  read, run\n"
                      "    .bss            0 bytes       5.0 MB        -  none\n");
}

TEST(DescribeProgram, OnlyShowsTheNamesOfFunctionsIfSomebodyAsks)
{
    const std::string text = describe_program(example(), false);
    expect_text(text, "It uses 3 functions from 2 libraries:\n"
                      "    KERNEL32.dll       2\n"
                      "    WS2_32.dll         1, but Windows only loads it if it's needed");
    EXPECT_EQ(text.find("ReadFile"), std::string::npos);

    expect_text(describe_program(example(), true), "    KERNEL32.dll       2\n"
                                                   "        ReadFile\n"
                                                   "        WriteFile\n");
    expect_text(describe_program(example(), true), "\n        number 23");
}

TEST(DescribeProgram, ShowsWhatALibraryOffers)
{
    ice::ProgramInfo program = example();
    program.kind = ice::ProgramKind::library;
    program.own_name = "real-name.dll";
    program.exports = {{"one", 1, ""}, {"", 2, "NTDLL.two"}};
    expect_text(describe_program(program, false), "It calls itself real-name.dll.");
    expect_text(describe_program(program, false), "It offers 2 functions to other programs.");
    expect_text(describe_program(program, true), "It offers 2 functions to other programs:\n"
                                                 "    one\n"
                                                 "    number 2, which is really NTDLL.two");
}

TEST(DescribeProgram, SaysWhatIsUnusual)
{
    ice::ProgramInfo program = example();
    program.entry_point = 0x9000'0000;
    program.imports.clear();
    program.sections.clear();
    program.overlay = {3000, 2'000'000};
    program.overlay_entropy = 7.99;
    program.problems = {ice::ProgramProblem::file_ends_early};
    const std::string text = describe_program(program, false);
    expect_text(text, "It starts at address 0x90000000, outside of every section.");
    expect_text(text, "It has no sections.");
    expect_text(text, "It doesn't say which functions of Windows it uses.");
    expect_text(text, "there are 2.0 MB more, with an entropy of 7.99.");
    expect_text(text, "Something is wrong with this program:\n    The file ends too early");
}

} // namespace
