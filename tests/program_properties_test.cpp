// SPDX-License-Identifier: GPL-3.0-or-later
//
// compare-with-pefile.py checks all of these numbers on thousands of real programs. Here are the
// cases that hardly any real program has.
#include "ice/program_properties.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <set>
#include <string>
#include <string_view>

namespace {

using ice::ProgramInfo;
using ice::ProgramKind;
using ice::ProgramSection;

ProgramSection section(std::string name, std::uint64_t size, double entropy)
{
    ProgramSection section;
    section.name = std::move(name);
    section.in_file = {1024, size};
    section.memory_size = static_cast<std::uint32_t>(size);
    section.entropy = entropy;
    return section;
}

ProgramSection code(std::string name, std::uint64_t size, double entropy)
{
    ProgramSection result = section(std::move(name), size, entropy);
    result.can_run = true;
    return result;
}

ProgramSection changing(std::string name, std::uint64_t size, double entropy)
{
    ProgramSection result = section(std::move(name), size, entropy);
    result.can_write = true;
    return result;
}

double number(const ProgramInfo& program, std::string_view name)
{
    const auto numbers = ice::number_properties();
    const auto property = std::ranges::find(numbers, name, &ice::NumberProperty::name);
    if (property == numbers.end()) {
        ADD_FAILURE() << "there is no number called " << name;
        return -1;
    }
    return property->value(ice::ProgramFacts(program));
}

TEST(ProgramProperties, HaveDifferentNames)
{
    std::set<std::string_view> names;
    for (const ice::NumberProperty& property : ice::number_properties()) {
        EXPECT_TRUE(names.insert(property.name).second) << property.name;
    }
}

TEST(ProgramProperties, AreZeroIfThereIsNothing)
{
    for (const ice::NumberProperty& property : ice::number_properties()) {
        EXPECT_EQ(property.value(ice::ProgramFacts(ProgramInfo{})), 0) << property.name;
    }
}

TEST(ProgramProperties, KnowWhatTheProgramIs)
{
    ProgramInfo program;
    program.kind = ProgramKind::window;
    EXPECT_EQ(number(program, "can_start"), 1);
    EXPECT_EQ(number(program, "is_for_terminal"), 0);
    program.kind = ProgramKind::terminal;
    EXPECT_EQ(number(program, "can_start"), 1);
    EXPECT_EQ(number(program, "is_for_terminal"), 1);
    program.kind = ProgramKind::library;
    EXPECT_EQ(number(program, "can_start"), 0);
    EXPECT_EQ(number(program, "is_library"), 1);
    program.kind = ProgramKind::driver;
    EXPECT_EQ(number(program, "is_driver"), 1);
    EXPECT_EQ(number(program, "is_library"), 0);
}

TEST(ProgramProperties, TakeTheMostRandomCode)
{
    ProgramInfo program;
    program.sections = {code(".text", 5000, 6.1), code(".tiny", 2047, 7.9),
                        code(".more", 3000, 6.5), code(".same", 9000, 6.5),
                        section(".data", 50'000, 7.8)};
    EXPECT_EQ(number(program, "code_entropy"), 6.5);
    EXPECT_EQ(number(program, "code_size"), 3000) << "it's the first one with this entropy";
    EXPECT_EQ(number(program, "random_code_size"), 0);
    program.sections.push_back(code(".upx", 2048, 7.01));
    EXPECT_EQ(number(program, "code_entropy"), 7.01);
    EXPECT_EQ(number(program, "random_code_size"), 2048);
    EXPECT_EQ(number(program, "code_sections"), 5);
}

TEST(ProgramProperties, TakeTheLargestPartWithoutCode)
{
    ProgramInfo program;
    program.sections = {code(".text", 90'000, 6), section(".a", 100, 1), section(".b", 300, 2),
                        section(".c", 300, 3)};
    EXPECT_EQ(number(program, "data_size"), 300);
    EXPECT_EQ(number(program, "data_entropy"), 2);
    EXPECT_EQ(number(program, "size_without_code"), 700);
    EXPECT_EQ(number(program, "size_of_sections"), 90'700);
}

TEST(ProgramProperties, FindTheResources)
{
    ProgramInfo program;
    program.sections = {section(".RSRC", 100, 1), section(".rsrc", 200, 2),
                        section(".rsrc2", 300, 3)};
    EXPECT_EQ(number(program, "resources_size"), 200) << "of two, it's the last one";
    EXPECT_EQ(number(program, "resources_entropy"), 2);
    EXPECT_EQ(number(program, "has_same_names"), 1) << "capital letters make no difference";
    program.sections.erase(program.sections.begin());
    EXPECT_EQ(number(program, "has_same_names"), 0);
    program.sections.front().name = ".Rsrc";
    EXPECT_EQ(number(program, "resources_size"), 200);
}

TEST(ProgramProperties, OnlyCareAboutLargePartsThatCanChange)
{
    ProgramInfo program;
    program.sections = {changing(".data", 20'479, 7.9), changing(".bss", 20'480, 5),
                        code(".text", 90'000, 6), section(".rsrc", 90'000, 7.9)};
    EXPECT_EQ(number(program, "changing_entropy"), 5);
    EXPECT_EQ(number(program, "random_changing_size"), 0);
    EXPECT_EQ(number(program, "changing_sections"), 2);
    EXPECT_EQ(number(program, "changing_code_size"), 0);
    program.sections[1].entropy = 7.5;
    program.sections[1].can_run = true;
    EXPECT_EQ(number(program, "random_changing_size"), 20'480);
    EXPECT_EQ(number(program, "changing_code_size"), 20'480);
}

TEST(ProgramProperties, NoticeSectionsThatGrow)
{
    ProgramInfo program;
    program.sections = {code(".text", 0, 0), changing(".data", 1000, 1), section(".x", 1, 1)};
    program.sections[0].memory_size = 65'535;
    program.sections[1].memory_size = 100'000;
    program.sections[2].memory_size = 9'000'000; // nobody can write anything there
    EXPECT_EQ(number(program, "growth"), 0);
    EXPECT_EQ(number(program, "code_growth"), 0);
    program.sections[0].memory_size = 65'536;
    program.sections[1].memory_size = 200'000;
    EXPECT_EQ(number(program, "growth"), 200);
    EXPECT_EQ(number(program, "code_growth"), 128) << "nothing is smaller than 512 bytes here";
    EXPECT_EQ(number(program, "empty_sections"), 1);
}

TEST(ProgramProperties, KnowWhereTheProgramStarts)
{
    ProgramInfo program;
    program.sections = {code(".text", 4096, 6), code("CODE  ", 8192, 5), code(".boot", 512, 4)};
    program.sections[0].address = 0x1000;
    program.sections[1].address = 0x2000;
    program.sections[2].address = 0x4000;
    const auto start_at = [&program](std::uint32_t address) {
        program.entry_point = address;
        return number(program, "start_size");
    };
    EXPECT_EQ(start_at(0x1FFF), 4096);
    EXPECT_EQ(number(program, "starts_in_strange_place"), 0);
    EXPECT_EQ(start_at(0x2000), 8192);
    EXPECT_EQ(number(program, "starts_in_strange_place"), 0);
    EXPECT_EQ(start_at(0x4010), 512);
    EXPECT_EQ(number(program, "start_entropy"), 4);
    EXPECT_EQ(number(program, "start_address"), 0x4010);
    EXPECT_EQ(number(program, "starts_in_strange_place"), 1);

    program.sections[2].memory_size = 16; // but Windows loads all that is in the file
    EXPECT_EQ(start_at(0x4010), 512);

    EXPECT_EQ(start_at(0x9000), 0) << "outside of every section";
    EXPECT_EQ(number(program, "starts_in_strange_place"), 0);
    EXPECT_EQ(start_at(0), 0) << "many libraries don't start anywhere";

    // The descriptions that the model has learned from only have the name.
    program.sections[2].name = ".TEXT";
    EXPECT_EQ(start_at(0x4010), 4096);
    program.sections[2].name = "";
    EXPECT_EQ(start_at(0x4010), 0);
}

TEST(ProgramProperties, CountWhatTheProgramUses)
{
    ProgramInfo program;
    program.imports = {{"KERNEL32.dll", false, {{"CreateFileW", 0}, {"CreateFileA", 0}, {"", 7}}},
                       {"KERNEL32.dll", false, {{"Sleep", 0}}},
                       {"kernel32.dll", false, {}},
                       {"USER32.dll", true, {{"MessageBoxW", 0}}}};
    EXPECT_EQ(number(program, "functions"), 4);
    EXPECT_EQ(number(program, "functions_by_number"), 1);
    EXPECT_EQ(number(program, "libraries"), 2) << "a delayed one doesn't count";
    const ice::ProgramFacts facts(program);
    EXPECT_EQ(facts.functions(), (std::set<std::string_view>{"CreateFile", "Sleep"}));
    EXPECT_EQ(facts.libraries(), (std::set<std::string>{"kernel32.dll"}));
}

TEST(ProgramProperties, TakeTheNumbersFromTheHeaders)
{
    ProgramInfo program;
    program.list_sizes = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160};
    EXPECT_EQ(number(program, "list_of_exports"), 10);
    EXPECT_EQ(number(program, "list_of_imports"), 20);
    EXPECT_EQ(number(program, "list_of_debug_info"), 70);
    EXPECT_EQ(number(program, "list_of_delayed_imports"), 140);
    program.build = {.linker = {14, 36},
                     .windows = {6, 1},
                     .subsystem = {5, 2},
                     .own = {3, 7},
                     .tool_count = 11,
                     .newest_tool = 34'000,
                     .headers_start = 256,
                     .headers_size = 1024,
                     .code_size = 1,
                     .data_size = 2,
                     .zeros_size = 3,
                     .stack_size = 1'000'000,
                     .base = 0x1'4000'0000,
                     .has_checksum = true};
    EXPECT_DOUBLE_EQ(number(program, "linker"), 14.36);
    EXPECT_DOUBLE_EQ(number(program, "windows"), 6.01);
    EXPECT_DOUBLE_EQ(number(program, "subsystem"), 5.02);
    EXPECT_DOUBLE_EQ(number(program, "own_version"), 3.07);
    EXPECT_EQ(number(program, "tools"), 11);
    EXPECT_EQ(number(program, "newest_tool"), 34'000);
    EXPECT_EQ(number(program, "headers_start"), 256);
    EXPECT_EQ(number(program, "headers_size"), 1024);
    EXPECT_EQ(number(program, "code_in_headers"), 1);
    EXPECT_EQ(number(program, "data_in_headers"), 2);
    EXPECT_EQ(number(program, "zeros_in_headers"), 3);
    EXPECT_EQ(number(program, "stack"), 1'000'000);
    EXPECT_EQ(number(program, "base"), 0x1'4000'0000);
    EXPECT_EQ(number(program, "has_checksum"), 1);
    program.build.characteristics = 0x0021;
    program.build.protections = 0x4140;
    EXPECT_EQ(number(program, "cannot_move"), 1);
    EXPECT_EQ(number(program, "uses_all_memory"), 1);
    EXPECT_EQ(number(program, "has_random_place"), 1);
    EXPECT_EQ(number(program, "cannot_run_data"), 1);
    EXPECT_EQ(number(program, "guards_jumps"), 1);
    EXPECT_EQ(number(program, "knows_terminal_servers"), 0);
}

TEST(ProgramProperties, TakeAsZeroWhatNobodyHasMeasured)
{
    ProgramInfo program;
    program.sections = {code(".text", 5000, 6)};
    program.sections[0].entropy.reset();
    EXPECT_EQ(number(program, "code_entropy"), 0);
    EXPECT_EQ(number(program, "code_size"), 0);
    EXPECT_EQ(number(program, "overlay_entropy"), 0);
}

} // namespace
