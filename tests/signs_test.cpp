// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/signs.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using ice::ProgramInfo;
using ice::ProgramKind;
using ice::ProgramProblem;
using ice::ProgramSection;
using ice::Sign;

constexpr double entropy_of_code = 6.4;

ProgramSection code(std::string name = ".text", double entropy = entropy_of_code)
{
    return {.name = std::move(name),
            .in_file = {1024, 100'000},
            .address = 0x1000,
            .memory_size = 100'000,
            .can_read = true,
            .can_run = true,
            .entropy = entropy};
}

ProgramSection data(std::string name = ".data", double entropy = 4)
{
    return {.name = std::move(name),
            .in_file = {200'000, 100'000},
            .address = 0x10'0000,
            .memory_size = 100'000,
            .can_read = true,
            .can_write = true,
            .entropy = entropy};
}

ice::ImportedLibrary library(std::string name, const std::vector<std::string>& functions)
{
    ice::ImportedLibrary library{.name = std::move(name), .functions = {}};
    for (const std::string& function : functions) {
        library.functions.push_back({function, 0});
    }
    return library;
}

// A program like most others. Every test changes one thing in it.
ProgramInfo harmless()
{
    ProgramInfo program;
    program.kind = ProgramKind::window;
    program.entry_point = 0x1234;
    program.sections = {code(), data()};
    program.imports = {
        library("KERNEL32.dll", std::vector<std::string>(100, "ReadFile")),
        library("USER32.dll", {"GetDC", "MessageBoxW", "GetClipboardData", "GetKeyState"})};
    return program;
}

// The detail of a sign, or nothing if the program doesn't have it.
std::optional<std::string> find(const ProgramInfo& program, Sign sign)
{
    const std::vector<ice::FoundSign> signs = ice::find_signs(program);
    const auto found = std::ranges::find(signs, sign, &ice::FoundSign::sign);
    return found != signs.end() ? std::optional(found->detail) : std::nullopt;
}

void expect_no_signs(const ProgramInfo& program)
{
    for (const ice::FoundSign& found : ice::find_signs(program)) {
        ADD_FAILURE() << "sign " << static_cast<int>(found.sign) << ": " << found.detail;
    }
}

TEST(Signs, AreNotInANormalProgram)
{
    expect_no_signs(harmless());
    expect_no_signs(ProgramInfo());

    ProgramInfo pictures = harmless(); // such as a library with pictures for other programs
    pictures.kind = ProgramKind::library;
    pictures.entry_point = 0;
    pictures.imports.clear();
    expect_no_signs(pictures);
}

TEST(Signs, IncludeCodeThatLooksRandom)
{
    ProgramInfo program = harmless();
    program.sections[0] = code(".text", 7.1);
    expect_no_signs(program);

    program.sections[0] = code(".text", 7.3);
    EXPECT_EQ(find(program, Sign::random_code), ".text");

    program.sections[0].in_file.size = 1000; // that's too little to say anything
    EXPECT_EQ(find(program, Sign::random_code), std::nullopt);
}

// The pictures of a program for .NET are in the same section as its code, and they are
// compressed. So this has its own sign, and it needs more.
TEST(Signs, KnowThatDotnetIsDifferent)
{
    ProgramInfo program = harmless();
    program.is_dotnet = true;
    program.imports = {library("mscoree.dll", {"_CorExeMain"})};
    expect_no_signs(program);

    program.sections[0] = code(".text", 7.4);
    expect_no_signs(program);

    program.sections[1] = data(".rsrc", 7.9);
    expect_no_signs(program);

    program.sections[0] = code(".text", 7.7);
    EXPECT_EQ(find(program, Sign::random_dotnet), ".text");
    EXPECT_EQ(ice::find_signs(program).size(), 1U);

    program.sections[0].in_file.size = 20'000; // one picture would be enough for that
    expect_no_signs(program);
}

TEST(Signs, IncludeDataThatLooksRandom)
{
    ProgramInfo program = harmless();
    program.sections[1] = data(".rsrc", 7.8);
    EXPECT_EQ(find(program, Sign::random_data), ".rsrc");

    program.sections[0].in_file.size = 1'000'000; // now it's only a small part
    expect_no_signs(program);

    program.sections[0].in_file.size = 30'000;
    program.sections[1].in_file.size = 20'000; // a small program can have a large picture
    expect_no_signs(program);
}

TEST(Signs, IncludeCodeThatCanChange)
{
    ProgramInfo program = harmless();
    program.sections[0].can_write = true;
    EXPECT_EQ(find(program, Sign::changes_its_code), ".text");

    program.kind = ProgramKind::driver; // many drivers are like this
    expect_no_signs(program);
}

TEST(Signs, IncludeCodeThatIsNotInTheFile)
{
    ProgramInfo program = harmless();
    program.sections.push_back(code(".more"));
    program.sections[2].in_file = {};
    program.sections[2].entropy.reset();
    EXPECT_EQ(find(program, Sign::code_only_in_memory), ".more");

    program.sections[2].memory_size = 4000;
    expect_no_signs(program);

    // Visual Studio does the same while somebody still works on a program.
    program.sections[2].memory_size = 100'000;
    program.sections[2].name = ".textbss";
    program.sections[2].can_write = true;
    expect_no_signs(program);
}

TEST(Signs, IncludeThePackersThatEverybodyKnows)
{
    ProgramInfo program = harmless();
    program.sections[0].name = "UPX1";
    EXPECT_EQ(find(program, Sign::packer), "UPX");
    program.sections[1].name = "UPX2"; // that's still only one sign
    EXPECT_EQ(ice::find_signs(program).size(), 1U);
    program.sections[0].name = ".vmp0";
    EXPECT_EQ(find(program, Sign::packer), "VMProtect");
}

TEST(Signs, IncludeAStartInAStrangePlace)
{
    ProgramInfo program = harmless();
    program.entry_point = 0x9000'0000;
    EXPECT_EQ(find(program, Sign::strange_start), "outside of every section");

    program.entry_point = 0x10'0000;
    program.sections[1].can_write = false;
    EXPECT_EQ(find(program, Sign::strange_start), ".data");

    program = harmless();
    program.sections[0].can_write = true;
    EXPECT_EQ(find(program, Sign::strange_start), ".text");

    // A virus adds its code at the end of another program.
    program = harmless();
    program.sections.push_back(code(".new"));
    program.sections[2].address = 0x20'0000;
    expect_no_signs(program);
    program.entry_point = 0x20'0000;
    EXPECT_EQ(find(program, Sign::strange_start), ".new");
}

TEST(Signs, KnowWhereProgramsNormallyStart)
{
    // The code can be larger in memory than in the file.
    ProgramInfo program = harmless();
    program.entry_point = 0x1000 + 90'000;
    program.sections[0].in_file.size = 80'000;
    expect_no_signs(program);

    // A few compilers put the code at the end of a small program.
    program = harmless();
    program.sections[1].address = 0x500;
    program.sections[1].memory_size = 0x100;
    program.sections[1].in_file.size = 0x100;
    std::swap(program.sections[0], program.sections[1]);
    expect_no_signs(program);
}

TEST(Signs, IncludeStrangeNames)
{
    ProgramInfo program = harmless();
    program.sections[1].name = "a\\x01\\x02";
    EXPECT_EQ(find(program, Sign::strange_name), "a\\x01\\x02");
    program.sections[1].name = "   ";
    EXPECT_EQ(find(program, Sign::strange_name), "   ");
    program.sections[1].name = "";
    EXPECT_EQ(find(program, Sign::strange_name), "");
    program.sections[1].name = "?g_Encry"; // Windows has this one
    expect_no_signs(program);
}

TEST(Signs, IncludeHardlyAnyFunctions)
{
    ProgramInfo program = harmless();
    program.imports.clear();
    EXPECT_EQ(find(program, Sign::no_functions), "");
    EXPECT_EQ(ice::find_signs(program).size(), 1U);

    program.imports = {library("KERNEL32.dll", std::vector<std::string>(15, "ReadFile"))};
    EXPECT_EQ(find(program, Sign::few_functions), "15");
    EXPECT_EQ(ice::find_signs(program).size(), 1U);
    program.imports[0].functions.push_back({"", 17});
    expect_no_signs(program);
}

TEST(Signs, IncludeLookingUpTheRest)
{
    ProgramInfo program = harmless();
    program.imports = {
        library("KERNEL32.dll", {"LoadLibraryA", "GetProcAddress", "VirtualProtect"})};
    EXPECT_EQ(find(program, Sign::few_functions), "3");
    EXPECT_EQ(find(program, Sign::looks_up_functions), "LoadLibrary, GetProcAddress");

    for (const char* const one : {"LoadLibraryA", "GetProcAddress"}) {
        program.imports = {library("KERNEL32.dll", {one})};
        EXPECT_EQ(find(program, Sign::looks_up_functions), std::nullopt) << one;
    }

    // Small libraries often have few functions, so only this is a sign there.
    program.kind = ProgramKind::library;
    program.imports = {library("KERNEL32.dll", {"ReadFile"})};
    expect_no_signs(program);
    program.imports = {library("KERNEL32.dll", std::vector<std::string>(18, "ReadFile")),
                       library("ntdll.dll", {"LdrLoadDll", "LdrGetProcedureAddress"})};
    EXPECT_EQ(find(program, Sign::looks_up_functions), "LdrLoadDll, LdrGetProcedureAddress");
    EXPECT_EQ(ice::find_signs(program).size(), 1U);
    program.imports[0].functions.push_back({"WriteFile", 0});
    expect_no_signs(program);
}

// Drivers and programs that run before Windows get their functions in other ways.
TEST(Signs, ExpectNoFunctionsOutsideOfNormalPrograms)
{
    ProgramInfo program = harmless();
    program.imports.clear();
    for (const ProgramKind kind :
         {ProgramKind::driver, ProgramKind::firmware, ProgramKind::other}) {
        program.kind = kind;
        expect_no_signs(program);
    }
    program.kind = ProgramKind::library;
    EXPECT_EQ(find(program, Sign::no_functions), "");
}

TEST(Signs, ExpectFewFunctionsInASmallProgram)
{
    ProgramInfo program = harmless();
    program.sections[0].in_file.size = 5'000;
    program.sections[1].in_file.size = 5'000;
    program.imports.clear();
    expect_no_signs(program);
}

// Every normal program can look up functions, for example because older versions of Windows
// don't have all of them.
TEST(Signs, ExpectThatProgramsLookUpAFewFunctions)
{
    ProgramInfo program = harmless();
    program.imports.push_back(library("KERNEL32.dll", {"LoadLibraryExW", "GetProcAddress"}));
    expect_no_signs(program);
}

TEST(Signs, IncludeListsThatMislead)
{
    ProgramInfo program = harmless();
    program.problems = {ProgramProblem::file_ends_early}; // such as a stopped download
    expect_no_signs(program);

    program.problems = {ProgramProblem::imports_damaged, ProgramProblem::ignored_imports};
    EXPECT_EQ(ice::find_signs(program), (std::vector<ice::FoundSign>{
                                            {Sign::ignored_imports, ""},
                                            {Sign::damaged_imports, ""},
                                        }));
}

TEST(Signs, IncludeWhatAProgramCanDoToOthers)
{
    ProgramInfo program = harmless();
    program.imports.push_back(library("KERNEL32.dll", {"SetThreadContext"}));
    expect_no_signs(program);
    program.imports.back() = library("KERNEL32.dll", {"WriteProcessMemory", "OpenProcess"});
    expect_no_signs(program);
    program.imports.push_back(library("kernel32.dll", {"CreateRemoteThread"}));
    EXPECT_EQ(find(program, Sign::gets_into_programs), "WriteProcessMemory, CreateRemoteThread");
}

TEST(Signs, IncludeDownloadsOnlyTogetherWithAStart)
{
    ProgramInfo program = harmless();
    program.imports.push_back(library("KERNEL32.dll", {"CreateProcessW"}));
    expect_no_signs(program);
    program.imports.back() = library("urlmon.dll", {"URLDownloadToFileW"});
    expect_no_signs(program);
    program.imports.push_back(library("SHELL32.dll", {"ShellExecuteExW"}));
    EXPECT_EQ(find(program, Sign::downloads_and_starts), "URLDownloadToFile, ShellExecuteEx");
}

// Many programs react to keys. Only together with the other two, it's worth a look.
TEST(Signs, IncludeSpyingOnlyIfAllOfItIsThere)
{
    ProgramInfo program = harmless();
    program.imports.push_back({.name = "WS2_32.dll", .functions = {{"", 115}}});
    expect_no_signs(program);
    program.imports.push_back(library("USER32.dll", {"GetAsyncKeyState"}));
    EXPECT_EQ(find(program, Sign::spies), "GetAsyncKeyState, GetClipboardData");

    program.imports[1] = library("GDI32.dll", {"BitBlt"}); // the screen, but not the clipboard
    EXPECT_EQ(find(program, Sign::spies), "GetAsyncKeyState, BitBlt");
    program.imports.erase(program.imports.begin() + 1);
    expect_no_signs(program);

    program = harmless();
    program.imports.push_back(library("USER32.dll", {"GetAsyncKeyState"}));
    expect_no_signs(program); // it can't send anything
}

TEST(Signs, IncludePasswords)
{
    ProgramInfo program = harmless();
    program.imports.push_back(library("ADVAPI32.dll", {"CredEnumerateW"}));
    EXPECT_EQ(find(program, Sign::reads_passwords), "CredEnumerate");
}

TEST(Signs, ComeInTheOrderOfTheList)
{
    ProgramInfo program = harmless();
    program.sections[0] = code("UPX1", 7.9);
    program.sections[0].can_write = true;
    program.imports = {library("KERNEL32.dll", {"LoadLibraryA", "GetProcAddress"}),
                       library("ADVAPI32.dll", {"CredEnumerateW"})};
    program.problems = {ProgramProblem::ignored_imports};

    const std::vector<ice::FoundSign> signs = ice::find_signs(program);
    EXPECT_EQ(signs.size(), 8U);
    EXPECT_TRUE(std::ranges::is_sorted(signs, std::ranges::less(), &ice::FoundSign::sign));
}

} // namespace
