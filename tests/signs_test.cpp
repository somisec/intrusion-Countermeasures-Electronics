// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/signs.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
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

// Data that stays as it is, such as pictures.
ProgramSection pictures(std::string name, double entropy)
{
    ProgramSection section = data(std::move(name), entropy);
    section.can_write = false;
    return section;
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
    program.has_resources = true;
    program.has_debug_info = true;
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

std::vector<Sign> signs_of(const ProgramInfo& program)
{
    std::vector<Sign> signs;
    for (const ice::FoundSign& found : ice::find_signs(program)) {
        signs.push_back(found.sign);
    }
    return signs;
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
    ProgramInfo terminal = harmless();
    terminal.kind = ProgramKind::terminal;
    expect_no_signs(terminal);

    ProgramInfo pictures = harmless(); // such as a library with pictures for other programs
    pictures.kind = ProgramKind::library;
    pictures.entry_point = 0;
    pictures.imports.clear();
    EXPECT_EQ(signs_of(pictures), std::vector{Sign::not_startable});
}

TEST(Signs, SayWhenNobodyCanStartIt)
{
    ProgramInfo program = harmless();
    for (const ProgramKind kind :
         {ProgramKind::library, ProgramKind::driver, ProgramKind::firmware, ProgramKind::other}) {
        program.kind = kind;
        EXPECT_EQ(signs_of(program), std::vector{Sign::not_startable}) << static_cast<int>(kind);
    }
}

TEST(Signs, IncludeCodeThatLooksRandom)
{
    ProgramInfo program = harmless();
    program.sections[0] = code(".text", 6.9);
    expect_no_signs(program);

    program.sections[0] = code(".text", 7.1);
    EXPECT_EQ(find(program, Sign::random_code), ".text");
    EXPECT_EQ(signs_of(program).size(), 1U);

    program.sections[0].in_file.size = 1000; // that's too little to say anything
    program.sections[1].in_file.size = 1000;
    expect_no_signs(program);
}

TEST(Signs, IncludeDataThatLooksRandom)
{
    ProgramInfo program = harmless();
    program.sections[1] = pictures(".rsrc", 7.8);
    EXPECT_EQ(find(program, Sign::random_data), ".rsrc");
    EXPECT_EQ(signs_of(program).size(), 1U);

    program.sections[0].in_file.size = 1'000'000; // now it's only a small part
    expect_no_signs(program);

    program.sections[0].in_file.size = 30'000;
    program.sections[1].in_file.size = 20'000; // a small program can have a large picture
    expect_no_signs(program);
}

// A packed program needs a place for its real code. Pictures don't have to change.
TEST(Signs, IncludeRandomPartsThatCanChange)
{
    ProgramInfo program = harmless();
    program.sections[0].in_file.size = 500'000; // so it doesn't have to be a large part
    program.sections[1] = data(".data", 6.9);
    expect_no_signs(program);
    program.sections[1] = data(".data", 7.1);
    EXPECT_EQ(find(program, Sign::random_and_changing), ".data");
    EXPECT_EQ(signs_of(program).size(), 1U);
    program.sections[0].in_file.size = 30'000;
    program.sections[1].in_file.size = 20'000;
    expect_no_signs(program);

    program.sections[0].in_file.size = 500'000;
    program.sections[1] = pictures(".rdata", 7.9);
    expect_no_signs(program);
}

TEST(Signs, IncludeCodeThatCanChange)
{
    ProgramInfo program = harmless();
    program.sections[0].can_write = true;
    EXPECT_EQ(find(program, Sign::changes_its_code), ".text");
    EXPECT_EQ(signs_of(program).size(), 1U);

    program.kind = ProgramKind::driver; // many drivers are like this
    EXPECT_EQ(signs_of(program), std::vector{Sign::not_startable});

    // Visual Studio does the same while somebody still works on a program.
    program = harmless();
    program.sections.insert(program.sections.begin(), code(".textbss"));
    program.sections[0].in_file = {};
    program.sections[0].entropy.reset();
    program.sections[0].address = 0x50'0000;
    program.sections[0].can_write = true;
    expect_no_signs(program);
}

// If the code of a program is in a single part that can change and looks random, that's enough
// for a warning. Among more than 3,000 programs on a normal PC, none is like that, except for
// those with a well-known packer.
TEST(Signs, CountAPackedPartThreeTimes)
{
    ProgramInfo program = harmless();
    program.sections[0] = code(".text", 7.9);
    program.sections[0].can_write = true;
    EXPECT_EQ(signs_of(program),
              (std::vector{Sign::random_code, Sign::changes_its_code, Sign::random_and_changing}));
}

// ffmpeg is like this, and many free programs come with a copy of it.
TEST(Signs, DoNotCareAboutARandomTableInALargeProgram)
{
    ProgramInfo program = harmless();
    program.sections[0].in_file.size = 80'000'000;
    program.sections.push_back(code(".rodata", 7.9));
    program.sections[2].in_file.size = 4'000'000;
    program.sections[2].can_write = true;
    EXPECT_EQ(signs_of(program), std::vector{Sign::changes_its_code});

    program.sections[2].in_file.size = 5'000'000; // now it's more than a twentieth of all
    EXPECT_EQ(signs_of(program),
              (std::vector{Sign::random_code, Sign::changes_its_code, Sign::random_and_changing}));
}

TEST(Signs, KnowPackersAndProtectors)
{
    ProgramInfo program = harmless();
    program.sections[0].name = "UPX1";
    EXPECT_EQ(find(program, Sign::packer), "UPX");
    program.sections[1].name = "UPX2"; // that's still only one sign
    EXPECT_EQ(signs_of(program).size(), 1U);

    program.sections[0].name = ".vmp0";
    program.sections[1].name = ".vmp1";
    EXPECT_EQ(find(program, Sign::protector), "VMProtect");
    EXPECT_EQ(signs_of(program).size(), 1U);
}

TEST(Signs, IncludeAStartInAStrangePlace)
{
    ProgramInfo program = harmless();
    program.entry_point = 0x9000'0000;
    EXPECT_EQ(find(program, Sign::strange_start), "outside of every section");

    program.entry_point = 0x10'0000;
    EXPECT_EQ(find(program, Sign::strange_start), ".data");

    // A virus adds its code at the end of another program.
    program = harmless();
    program.sections.push_back(code(".new"));
    program.sections[2].address = 0x20'0000;
    expect_no_signs(program);
    program.entry_point = 0x20'0000;
    EXPECT_EQ(find(program, Sign::strange_start), ".new");
    EXPECT_EQ(signs_of(program).size(), 1U);

    program.kind = ProgramKind::driver; // they start in a part that they only need once
    EXPECT_EQ(signs_of(program), std::vector{Sign::not_startable});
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

TEST(Signs, IncludeANameThatIsThereTwice)
{
    ProgramInfo program = harmless();
    program.sections.push_back(data(".bss"));
    expect_no_signs(program);
    program.sections.push_back(data(".data"));
    EXPECT_EQ(find(program, Sign::same_name), ".data");
    EXPECT_EQ(signs_of(program).size(), 1U);
}

TEST(Signs, IncludeProgramsWithoutAnyResources)
{
    ProgramInfo program = harmless();
    program.has_resources = false;
    EXPECT_EQ(signs_of(program), std::vector{Sign::no_resources});

    program.kind = ProgramKind::library; // many of them don't need any
    EXPECT_EQ(signs_of(program), std::vector{Sign::not_startable});
}

TEST(Signs, IncludeALotAfterTheEnd)
{
    ProgramInfo program = harmless();
    program.overlay = {300'000, 300'000};
    program.overlay_entropy = 4;
    expect_no_signs(program);
    program.overlay.size = 300'001;
    EXPECT_EQ(signs_of(program), std::vector{Sign::large_overlay});

    program.overlay_entropy = 7.9; // the packed files of an installer
    expect_no_signs(program);
    program.overlay_entropy.reset(); // nobody has measured it
    expect_no_signs(program);
}

// Measuring takes most of the time, so a scan only does it where it can make a difference.
TEST(Signs, OnlyNeedTheEntropyOfSomeParts)
{
    const auto needs = [](ProgramSection section, std::uint64_t size, std::uint64_t all) {
        section.in_file.size = size;
        return ice::needs_entropy(section, all);
    };
    EXPECT_FALSE(needs(code(), 2'000, 30'000));
    EXPECT_TRUE(needs(code(), 3'000, 30'000));
    EXPECT_FALSE(needs(code(), 3'000, 60'000)); // it's a small part of the program
    EXPECT_FALSE(needs(data(), 20'000, 90'000));
    EXPECT_TRUE(needs(data(), 21'000, 90'000)); // it can change
    EXPECT_FALSE(needs(pictures(".rsrc", 7.9), 21'000, 90'000));
    EXPECT_TRUE(needs(pictures(".rsrc", 7.9), 31'000, 90'000)); // it's a large part

    ProgramInfo program = harmless();
    program.overlay = {300'000, 200'000};
    EXPECT_FALSE(ice::needs_entropy_of_overlay(program));
    program.overlay.size = 400'000;
    EXPECT_TRUE(ice::needs_entropy_of_overlay(program));
    program.is_dotnet = true; // then it's a sign in any case
    EXPECT_FALSE(ice::needs_entropy_of_overlay(program));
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

    // Nobody needs this one for anything else.
    program = harmless();
    program.imports.push_back(library("KERNEL32.dll", {"VirtualAllocEx"}));
    EXPECT_EQ(find(program, Sign::gets_into_programs), "VirtualAllocEx");
    program.imports.back() = library("KERNEL32.dll", {"VirtualAlloc"});
    expect_no_signs(program);

    // Every program from the Zig compiler has these two, but it only uses them for itself.
    program.imports.back() = library("ntdll.dll", {"NtMapViewOfSection", "NtCreateThreadEx"});
    expect_no_signs(program);
}

TEST(Signs, OnlyNameTheFunctionsThatBelongToThem)
{
    ProgramInfo program = harmless();
    program.imports.push_back(library("KERNEL32.dll", {"VirtualAllocEx", "WinExec"}));
    program.imports.push_back(library("urlmon.dll", {"URLDownloadToFileA"}));
    EXPECT_EQ(find(program, Sign::gets_into_programs), "VirtualAllocEx");
    EXPECT_EQ(find(program, Sign::downloads_and_starts), "URLDownloadToFile, WinExec");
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

ProgramInfo harmless_dotnet()
{
    ProgramInfo program = harmless();
    program.is_dotnet = true;
    program.sections = {code(".text", 5.5), pictures(".rsrc", 4), data(".reloc", 0.1)};
    program.imports = {library("mscoree.dll", {"_CorExeMain"})};
    return program;
}

// The pictures of a program for .NET are in the same section as its code, and they are
// compressed. So this has its own sign, and it needs more.
TEST(Signs, ExpectPicturesInAProgramForDotnet)
{
    ProgramInfo program = harmless_dotnet();
    expect_no_signs(program);

    program.sections[0] = code(".text", 7.8);
    program.sections[1] = pictures(".rsrc", 7.95);
    expect_no_signs(program);

    program.sections[0] = code(".text", 7.95);
    EXPECT_EQ(find(program, Sign::random_dotnet), ".text");
    EXPECT_EQ(signs_of(program).size(), 1U);

    program.sections[0].in_file.size = 20'000; // one picture would be enough for that
    expect_no_signs(program);
}

TEST(Signs, IncludeWhatCompilersForDotnetDoNotDo)
{
    ProgramInfo program = harmless_dotnet();
    program.has_resources = false; // but this is normal here
    program.sections[0].can_write = true;
    program.entry_point = 0x9000'0000;
    expect_no_signs(program);

    program = harmless_dotnet();
    program.overlay = {300'000, 8};
    EXPECT_EQ(signs_of(program), std::vector{Sign::dotnet_overlay});

    program = harmless_dotnet();
    program.sections.push_back(data(".more"));
    EXPECT_EQ(find(program, Sign::dotnet_sections), "4");
    EXPECT_EQ(signs_of(program).size(), 1U);
    program.imports.push_back(library("KERNEL32.dll", {"ReadFile"})); // so it has parts in C++
    expect_no_signs(program);

    program = harmless_dotnet();
    program.has_debug_info = false;
    EXPECT_EQ(signs_of(program), std::vector{Sign::dotnet_without_debug_info});
    program.kind = ProgramKind::library;
    EXPECT_EQ(signs_of(program), std::vector{Sign::not_startable});
}

TEST(Signs, ComeInTheOrderOfTheList)
{
    ProgramInfo program = harmless();
    program.kind = ProgramKind::library;
    program.sections = {code("UPX1", 7.9), data("UPX1", 7.9), pictures("", 7.9)};
    program.sections[0].can_write = true;
    program.sections[2].in_file.size = 200'000;
    program.entry_point = 0x9000'0000;
    program.imports = {library("KERNEL32.dll", {"WriteProcessMemory", "CreateRemoteThread"}),
                       library("urlmon.dll", {"URLDownloadToFileA", "WinExec"})};
    program.overlay = {300'000, 400'000};
    program.overlay_entropy = 1;
    program.problems = {ProgramProblem::imports_damaged, ProgramProblem::ignored_imports};

    const std::vector<Sign> signs = signs_of(program);
    EXPECT_EQ(signs.size(), 14U);
    EXPECT_TRUE(std::ranges::is_sorted(signs));
}

} // namespace
