// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/program_reader.h"

#include "ice/byte_io.h"
#include "ice/contents.h"
#include "ice/learned_model.h"
#include "ice/program_info.h"
#include "ice/scan_messages.h"
#include "ice/signs.h"
#include "test_program.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace {

using ice::ProgramProblem;

constexpr std::uint64_t everything = ~std::uint64_t{0};

// Counts how much work a program makes.
class CountingContents final : public ice::Contents {
public:
    explicit CountingContents(std::string_view bytes)
        : bytes_({reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()})
    {
    }

    [[nodiscard]] std::uint64_t size() const override { return bytes_.size(); }
    [[nodiscard]] std::size_t read(std::uint64_t place, std::span<std::uint8_t> into) override
    {
        ++reads;
        bytes_read += into.size();
        return bytes_.read(place, into);
    }

    std::uint64_t reads = 0;
    std::uint64_t bytes_read = 0;

private:
    ice::MemoryContents bytes_;
};

ice::ProgramInfo read(std::string_view program, const ice::ProgramLimits& limits = {})
{
    CountingContents contents(program);
    return read_program(contents, limits);
}

std::string why_not(std::string_view program)
{
    try {
        (void)read(program);
    } catch (const ice::DamagedData& error) {
        return error.what();
    }
    return "";
}

std::vector<std::string> names_of(const ice::ImportedLibrary& library)
{
    std::vector<std::string> names;
    for (const ice::ImportedFunction& function : library.functions) {
        names.push_back(function.name.empty() ? '#' + std::to_string(function.number)
                                              : function.name);
    }
    return names;
}

using Names = std::vector<std::string>;
using Problems = std::vector<ProgramProblem>;

// One program with a bit of everything.
TestProgram full_program()
{
    TestProgram program;
    program.sections = {{".text", std::string(700, 'c'), TestProgram::can_run},
                        {".data", "some data", TestProgram::can_write, 0x3000}};
    program.imports = {{"KERNEL32.dll", {"CreateFileW", "ReadFile"}}, {"WS2_32.dll", {"#23"}}};
    program.delayed_imports = {{"USER32.dll", {"MessageBoxW"}}};
    program.exports = {{"first", ""}, {"", ""}, {"third", "NTDLL.RtlAllocateHeap"}};
    program.overlay = "files of an installer";
    program.signature = std::string(100, 's');
    return program;
}

} // namespace

TEST(ReadProgram, FindsTheBasics)
{
    TestProgram program;
    const ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.processor, ice::Processor::x64);
    EXPECT_EQ(info.kind, ice::ProgramKind::terminal);
    EXPECT_TRUE(info.is_64_bit);
    EXPECT_FALSE(info.is_dotnet);
    EXPECT_EQ(info.date, 1'700'000'000U);
    EXPECT_EQ(info.entry_point, 0x1010U);
    EXPECT_EQ(info.problems, Problems{});

    program.is_64_bit = false;
    program.is_library = true;
    const ice::ProgramInfo old = read(program.build());
    EXPECT_EQ(old.processor, ice::Processor::x86);
    EXPECT_EQ(old.kind, ice::ProgramKind::library);
    EXPECT_FALSE(old.is_64_bit);
}

TEST(ReadProgram, FindsTheSections)
{
    const ice::ProgramInfo info = read(full_program().build());
    ASSERT_GE(info.sections.size(), 2U);
    const ice::ProgramSection& code = info.sections[0];
    EXPECT_EQ(code.name, ".text");
    EXPECT_EQ(code.address, 0x1000U);
    EXPECT_EQ(code.memory_size, 700U);
    EXPECT_EQ(code.in_file, (ice::FilePart{0x400, 1024}));
    EXPECT_TRUE(code.can_read && code.can_run && !code.can_write);

    const ice::ProgramSection& data = info.sections[1];
    EXPECT_EQ(data.name, ".data");
    EXPECT_EQ(data.address, 0x2000U);
    EXPECT_EQ(data.memory_size, 0x3000U);
    EXPECT_EQ(data.in_file, (ice::FilePart{0x800, 512}));
    EXPECT_TRUE(data.can_read && data.can_write && !data.can_run);
}

TEST(ReadProgram, MeasuresTheEntropyOfEverySection)
{
    std::string random;
    for (int i = 0; i < 1024; ++i) {
        random += static_cast<char>(i);
    }
    TestProgram program;
    program.sections = {{"same", std::string(512, 'x')}, {"random", random}, {"empty", "", 0, 9}};
    const ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.sections.at(0).entropy, 0.0);
    EXPECT_DOUBLE_EQ(info.sections.at(1).entropy.value(), 8);
    EXPECT_EQ(info.sections.at(2).entropy, std::nullopt);
}

TEST(ReadProgram, FindsTheFunctionsThatItUses)
{
    for (const bool is_64_bit : {true, false}) {
        TestProgram program = full_program();
        program.is_64_bit = is_64_bit;
        const ice::ProgramInfo info = read(program.build());
        ASSERT_EQ(info.imports.size(), 3U);
        EXPECT_EQ(info.imports[0].name, "KERNEL32.dll");
        EXPECT_EQ(names_of(info.imports[0]), (Names{"CreateFileW", "ReadFile"}));
        EXPECT_FALSE(info.imports[0].delayed);
        EXPECT_EQ(info.imports[1].name, "WS2_32.dll");
        EXPECT_EQ(names_of(info.imports[1]), Names{"#23"});
        EXPECT_EQ(info.imports[2].name, "USER32.dll");
        EXPECT_EQ(names_of(info.imports[2]), Names{"MessageBoxW"});
        EXPECT_TRUE(info.imports[2].delayed);
    }
}

TEST(ReadProgram, FindsTheFunctionsThatItOffers)
{
    const ice::ProgramInfo info = read(full_program().build());
    EXPECT_EQ(info.own_name, "test.dll");
    const std::vector<ice::ExportedFunction> expected{
        {"first", 5, ""}, {"third", 7, "NTDLL.RtlAllocateHeap"}, {"", 6, ""}};
    EXPECT_EQ(info.exports, expected);
}

TEST(ReadProgram, KnowsHowLargeTheListsAre)
{
    using ice::ProgramList;
    for (const bool is_64_bit : {false, true}) {
        TestProgram program;
        program.is_64_bit = is_64_bit;
        std::string bytes = program.build();
        EXPECT_EQ(read(bytes).list_sizes, (std::array<std::uint32_t, 16>{}));
        EXPECT_FALSE(read(bytes).has(ProgramList::resources));

        put(bytes, program.directory(2) + 4, 1000, 4);
        put(bytes, program.directory(13) + 4, 17, 4);
        put(bytes, program.directory(15) + 4, 0xFFFF'FFFF, 4);
        const ice::ProgramInfo info = read(bytes);
        EXPECT_TRUE(info.has(ProgramList::resources));
        EXPECT_FALSE(info.has(ProgramList::debug_info));
        EXPECT_EQ(info.size_of(ProgramList::resources), 1000U);
        EXPECT_EQ(info.size_of(ProgramList::delayed_imports), 17U);
        EXPECT_EQ(info.list_sizes.back(), 0xFFFF'FFFFU);

        // Windows doesn't look at a list if the headers say that there are fewer of them.
        put(bytes, program.directory(0) - 4, 2, 4);
        EXPECT_FALSE(read(bytes).has(ProgramList::resources));
    }
}

TEST(ReadProgram, KnowsHowMuchMemoryTheProgramNeeds)
{
    TestProgram program;
    program.sections[0].memory_size = 0x5001;
    const ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.memory_size, 0x7000U); // the headers need a page as well
    EXPECT_EQ(info.memory_step, 0x1000U);
}

TEST(ReadProgram, FindsWhatComesAfterTheLastSection)
{
    TestProgram program;
    EXPECT_EQ(read(program.build()).overlay, ice::FilePart{});

    const std::size_t end = program.build().size();
    program.overlay = std::string(1000, 'o');
    const ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.overlay, (ice::FilePart{end, 1000}));
    EXPECT_EQ(info.overlay_entropy, 0.0);
    EXPECT_EQ(info.problems, Problems{});
}

// Nearly every program from a company has a signature there, and that's nothing unusual.
TEST(ReadProgram, KnowsThatTheSignatureIsNoHiddenData)
{
    TestProgram program;
    const std::size_t end = program.build().size();
    program.signature = std::string(5000, 's');
    ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.signature, (ice::FilePart{end, 5008}));
    EXPECT_EQ(info.overlay, ice::FilePart{});

    program.overlay = std::string(80, 'o');
    info = read(program.build() + std::string(20, 'p'));
    EXPECT_EQ(info.signature, (ice::FilePart{end + 80, 5008}));
    EXPECT_EQ(info.overlay, (ice::FilePart{end, 100})) << "before and after the signature";
    EXPECT_GT(info.overlay_entropy.value(), 0.5);
}

// Signatures start at a multiple of 8, so there can be a few empty bytes in front of one.
TEST(ReadProgram, DoesNotReportTheSpaceInFrontOfASignature)
{
    TestProgram program;
    program.signature = std::string(100, 's');
    std::string bytes = program.build();
    put(bytes, program.section(0) + 16, 1024 - 7, 4);
    EXPECT_EQ(read(bytes).overlay, ice::FilePart{});
    put(bytes, program.section(0) + 16, 1024 - 8, 4);
    EXPECT_EQ(read(bytes).overlay, (ice::FilePart{0x400 + 1024 - 8, 8}));
}

TEST(ReadProgram, DoesNotRelyOnTheOrderOfTheSections)
{
    TestProgram program;
    program.sections = {{"a", std::string(512, 'a')}, {"b", std::string(512, 'b')}};
    program.overlay = std::string(50, 'o');
    std::string bytes = program.build();
    put(bytes, program.section(0) + 20, 0x600, 4); // the first one comes second in the file
    put(bytes, program.section(1) + 20, 0x400, 4);
    EXPECT_EQ(read(bytes).overlay, (ice::FilePart{0x800, 50}));
}

TEST(ReadProgram, DoesNotCallEverythingASignature)
{
    TestProgram program;
    program.signature = std::string(100, 's');
    const std::string good = program.build();
    const std::size_t end = good.size() - 108;

    std::string other_kind = good;
    put(other_kind, end + 6, 1, 2);
    EXPECT_EQ(read(other_kind).signature, ice::FilePart{});
    EXPECT_EQ(read(other_kind).overlay, (ice::FilePart{end, 108}));

    std::string too_long = good;
    put(too_long, program.directory(4) + 4, 109, 4);
    EXPECT_EQ(read(too_long).signature, ice::FilePart{});
}

TEST(ReadProgram, KnowsTheNamesForDebugging)
{
    TestProgram program;
    const std::string good = program.build();
    // Three entries with 18 bytes each, and then the long names with their size.
    std::string with_names = good + std::string(54, 'n') + to_bytes_of(14, 4) + "long names";
    put(with_names, TestProgram::start + 12, good.size(), 4);
    put(with_names, TestProgram::start + 16, 3, 4);
    const ice::ProgramInfo info = read(with_names);
    EXPECT_EQ(info.symbols, (ice::FilePart{good.size(), 68}));
    EXPECT_EQ(info.overlay, ice::FilePart{});
}

TEST(ReadProgram, NoticesDotNet)
{
    TestProgram program;
    std::string header = to_bytes_of(72, 4) + std::string(68, '\0');
    program.sections = {{".text", header, TestProgram::can_run}};
    std::string bytes = program.build();
    put(bytes, program.directory(14), 0x1000, 4);
    put(bytes, program.directory(14) + 4, 72, 4);
    EXPECT_TRUE(read(bytes).is_dotnet);
    put(bytes, 0x400, 71, 4);
    EXPECT_FALSE(read(bytes).is_dotnet);
}

TEST(ReadProgram, NoticesPython)
{
    const std::string mark = "MEI\x0C\x0B\x0A\x0B\x0E";
    TestProgram program;
    program.overlay = std::string(10'000, 'x') + mark + std::string(80, 'x');
    EXPECT_TRUE(read(program.build()).is_python);
    program.signature = "signature";
    EXPECT_TRUE(read(program.build()).is_python);
    program.overlay = "something else";
    EXPECT_FALSE(read(program.build()).is_python);
    EXPECT_TRUE(read(program.build() + mark).is_python) << "it can also come after the signature";

    program.overlay = mark;
    EXPECT_TRUE(read(program.build()).is_python);
    program.overlay = mark + std::string(4096, 'x');
    EXPECT_FALSE(read(program.build()).is_python) << "it's too far away from the end";
    program.overlay = "MEI and something else";
    EXPECT_FALSE(read(program.build()).is_python);
    program.overlay = "";
    program.sections.push_back({".data", mark});
    EXPECT_FALSE(read(program.build()).is_python);
}

// Windows' own programs have a checksum in the place of the date. As a date, that could be in
// the year 2086.
TEST(ReadProgram, DoesNotCallAChecksumADate)
{
    TestProgram program;
    const std::string line = std::string(12, '\0') + to_bytes_of(16, 4) + std::string(12, '\0');
    program.sections = {{".rdata", std::string(28, '\0') + line}};
    std::string bytes = program.build();
    put(bytes, program.directory(6), 0x1000, 4);
    put(bytes, program.directory(6) + 4, 28, 4);
    EXPECT_NE(read(bytes).date, std::nullopt) << "only the first line belongs to the list";
    put(bytes, program.directory(6) + 4, 56, 4);
    EXPECT_EQ(read(bytes).date, std::nullopt);
}

// A name could change the colours of a terminal, or look like a message from ICE.
TEST(ReadProgram, MakesNamesHarmless)
{
    TestProgram program;
    program.sections = {{"\x1B[31m\n", "data"}};
    program.imports = {{"evil\r\n\x9B.dll", {"\x07"}}};
    program.exports = {{"\xE2\x80\xAEgpj", ""}};
    const ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.sections.at(0).name, "\\x1b[31m\\x0a");
    EXPECT_EQ(info.imports.at(0).name, "evil\\x0d\\x0a\\x9b.dll");
    EXPECT_EQ(names_of(info.imports.at(0)), Names{"\\x07"});
    EXPECT_EQ(info.exports.at(0).name, "\\xe2\\x80\\xaegpj");
}

// These are tricks to show other programs something else than Windows. ICE has to see what
// Windows sees.

TEST(ReadProgram, RoundsTheStartOfASectionLikeWindows)
{
    TestProgram program = full_program();
    const ice::ProgramInfo expected = read(program.build());
    std::string bytes = program.build();
    for (std::size_t i = 0; i < expected.sections.size(); ++i) {
        const std::size_t place = program.section(i) + 20;
        put(bytes, place, expected.sections[i].in_file.start + 0x1FF, 4);
    }
    const ice::ProgramInfo info = read(bytes);
    EXPECT_EQ(info.sections.at(0).in_file.start, 0x400U);
    EXPECT_EQ(info.imports, expected.imports);
    EXPECT_EQ(info.exports, expected.exports);
}

// Gives the place of the first library in the file. It's in the second section here.
std::size_t place_of_imports(const TestProgram& program, const std::string& bytes)
{
    const auto value_at = [&](std::size_t place) {
        return std::size_t{static_cast<std::uint8_t>(bytes.at(place))};
    };
    const std::size_t address =
        value_at(program.directory(1)) + 256 * value_at(program.directory(1) + 1);
    return address - 0x2000 + static_cast<std::size_t>(read(bytes).sections.at(1).in_file.start);
}

TEST(ReadProgram, UsesTheSecondListIfTheFirstOneIsMissing)
{
    TestProgram program;
    program.imports = {{"KERNEL32.dll", {"ReadFile"}}};
    const std::string good = program.build();
    const ice::ProgramInfo expected = read(good);
    const std::size_t table = place_of_imports(program, good);
    // The program has 0x3000 bytes in memory.
    for (const std::uint32_t first_list : {0U, 0x3001U, 0x7FFF'0000U}) {
        std::string bytes = good;
        put(bytes, table, first_list, 4);
        EXPECT_EQ(read(bytes).imports, expected.imports) << first_list;
        EXPECT_EQ(read(bytes).problems, Problems{}) << first_list;
    }
    // Windows still accepts this one, and then the program crashes.
    std::string bytes = good;
    put(bytes, table, 0x3000, 4);
    EXPECT_EQ(read(bytes).problems, Problems{ProgramProblem::imports_damaged});
}

// Windows doesn't mind if a list is in the headers. So the real one could hide there, and the
// second one could have harmless names in it.
TEST(ReadProgram, FindsAListOfFunctionsInTheHeaders)
{
    TestProgram program;
    program.imports = {{"KERNEL32.dll", {"ReadFile"}}};
    std::string bytes = program.build();
    put(bytes, place_of_imports(program, bytes), 0x300, 4);
    put(bytes, 0x300, 0x8000'0000'0000'0063, 8);
    const ice::ProgramInfo info = read(bytes);
    ASSERT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(names_of(info.imports[0]), Names{"#99"});
    EXPECT_EQ(info.problems, Problems{});
}

// If the second list is empty, Windows doesn't load the library, whatever the first one says.
TEST(ReadProgram, LeavesOutLibrariesThatWindowsLeavesOut)
{
    TestProgram program;
    program.imports = {{"decoy.dll", {"one", "two"}}, {"real.dll", {"three"}}};
    const std::string good = program.build();
    const std::size_t table = place_of_imports(program, good);
    std::string bytes = good;
    put(bytes, table + 16, 0x1FF0, 4); // there are only zeros
    ice::ProgramInfo info = read(bytes);
    ASSERT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(info.imports[0].name, "real.dll");
    EXPECT_EQ(info.problems, Problems{ProgramProblem::ignored_imports});

    // Without any functions, nobody can be misled.
    put(bytes, table, 0, 4);
    info = read(bytes);
    EXPECT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(info.problems, Problems{});

    // For a driver, only the first list counts.
    bytes = good;
    put(bytes, table + 16, 0x1FF0, 4);
    put(bytes, TestProgram::start + 24 + 68, 1, 2);
    EXPECT_EQ(read(bytes).imports.size(), 2U);
    EXPECT_EQ(read(bytes).problems, Problems{});
}

// Windows looks for the section with the list, and it believes the headers.
TEST(ReadProgram, IgnoresAListThatWindowsIgnores)
{
    TestProgram program;
    program.imports = {{"KERNEL32.dll", {"ReadFile"}}};
    const std::string good = program.build();
    const ice::ProgramInfo expected = read(good);
    const std::size_t offset = place_of_imports(program, good) - 0x800;

    std::string too_short = good;
    put(too_short, program.section(1) + 16, offset, 4);
    std::string in_headers = good;
    in_headers.replace(0x300, 40, good.substr(0x800 + offset, 40));
    put(in_headers, program.directory(1), 0x300, 4);
    for (const std::string& bytes : {too_short, in_headers}) {
        const ice::ProgramInfo info = read(bytes);
        EXPECT_TRUE(info.imports.empty());
        EXPECT_EQ(info.problems, Problems{ProgramProblem::ignored_imports});

        std::string with_addresses = bytes; // now Windows knows where they belong
        put(with_addresses, program.directory(12), 0x2000, 4);
        EXPECT_EQ(read(with_addresses).imports, expected.imports);
        std::string driver = bytes;
        put(driver, TestProgram::start + 24 + 68, 1, 2);
        EXPECT_EQ(read(driver).imports, expected.imports);
    }

    std::string nothing_in_it = in_headers;
    put(nothing_in_it, 0x300 + 12, 0, 4);
    EXPECT_EQ(read(nothing_in_it).problems, Problems{});

    std::string just_enough = good;
    put(just_enough, program.section(1) + 16, offset + 1, 4);
    EXPECT_EQ(read(just_enough).imports, expected.imports);
    EXPECT_EQ(read(just_enough).problems, Problems{});
}

// Windows accepts up to 65,535 of them.
TEST(ReadProgram, FindsAListInTheLastOfManySections)
{
    TestProgram program;
    program.sections.resize(3000, {"x", "", TestProgram::can_read, 0x1000});
    program.imports = {{"KERNEL32.dll", {"ReadFile"}}};
    const ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.problems, Problems{ProgramProblem::too_many_sections});
    EXPECT_EQ(info.sections.size(), 2048U);
    ASSERT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(names_of(info.imports[0]), Names{"ReadFile"});
    EXPECT_EQ(info.overlay, ice::FilePart{}) << "the last section belongs to the program";
}

// A section with one library in it. The list of its functions is at the end of the data.
TestProgram program_with_list_at_the_end()
{
    std::string data = std::string(12, '\0') + to_bytes_of(0x1100, 4) + to_bytes_of(0x11F8, 4);
    data.resize(0x100);
    data += "KERNEL32.dll";
    data.resize(0x1F8);
    data += to_bytes_of(0x8000'0000'0000'0007, 8);
    TestProgram program;
    program.sections = {{".data", data, TestProgram::can_read, 0x1000}};
    return program;
}

// Nothing in the file ends the list, only the zeros in memory. Windows always loads whole pages,
// so there are some even if the headers say that the section ends with its data, or say nothing.
TEST(ReadProgram, KnowsThatThereAreZerosAfterASection)
{
    const TestProgram program = program_with_list_at_the_end();
    for (const std::uint32_t memory_size : {0x1000U, 0x200U, 0U}) {
        std::string bytes = program.build() + std::string(100, 'x');
        put(bytes, program.directory(1), 0x1000, 4);
        put(bytes, program.section(0) + 8, memory_size, 4);
        const ice::ProgramInfo info = read(bytes);
        ASSERT_EQ(info.imports.size(), 1U) << memory_size;
        EXPECT_EQ(info.imports[0].name, "KERNEL32.dll");
        EXPECT_EQ(names_of(info.imports[0]), Names{"#7"});
        EXPECT_EQ(info.problems, Problems{}) << memory_size;
    }
}

// If the headers say that a section is a bit shorter, Windows still loads all of the last 512
// bytes. So somebody could hide the list of functions there.
TEST(ReadProgram, LooksAtTheLastStepOfASection)
{
    const TestProgram program = program_with_list_at_the_end();
    std::string bytes = program.build();
    put(bytes, program.directory(1), 0x1000, 4);
    put(bytes, program.section(0) + 16, 0x181, 4);
    const ice::ProgramInfo info = read(bytes);
    ASSERT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(names_of(info.imports[0]), Names{"#7"});
}

TEST(ReadProgram, StopsWhereWindowsStops)
{
    TestProgram program;
    program.imports = {{"real.dll", {"one"}}, {"end.dll", {"two"}}, {"decoy.dll", {"three"}}};
    const std::string good = program.build();
    const std::size_t line = place_of_imports(program, good) + 20;
    EXPECT_EQ(read(good).imports.size(), 3U);
    for (const std::size_t field : {12U, 16U}) { // the name, and the list of functions
        std::string bytes = good;
        put(bytes, line + field, 0, 4);
        const ice::ProgramInfo info = read(bytes);
        ASSERT_EQ(info.imports.size(), 1U) << field;
        EXPECT_EQ(info.imports[0].name, "real.dll");
        EXPECT_EQ(info.problems, Problems{});
    }
}

// Visual C++ 6 wrote complete addresses into the lists of delayed libraries and functions.
TEST(ReadProgram, FindsDelayedFunctionsInVeryOldPrograms)
{
    TestProgram program;
    program.is_64_bit = false;
    std::string data = to_bytes_of(0, 4) + to_bytes_of(0x40'1100, 4) + std::string(8, '\0') +
                       to_bytes_of(0x40'1120, 4);
    data.resize(0x100);
    data += "OLD.dll";
    data.resize(0x120);
    data += to_bytes_of(0x8000'0009, 4) + to_bytes_of(0x40'1140, 4);
    data.resize(0x142);
    data += "RegCloseKey";
    data.resize(0x200);
    program.sections = {{".data", data}};
    std::string bytes = program.build();
    put(bytes, program.directory(13), 0x1000, 4);
    const ice::ProgramInfo info = read(bytes);
    ASSERT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(info.imports[0].name, "OLD.dll");
    EXPECT_EQ(names_of(info.imports[0]), (Names{"#9", "RegCloseKey"}));
    EXPECT_EQ(info.problems, Problems{});
}

// In memory, the sections are right behind each other.
TEST(ReadProgram, ReadsANameThatIsInTwoSections)
{
    TestProgram program = program_with_list_at_the_end();
    program.sections[0].data.resize(0x1000);
    program.sections[0].data.replace(0xFFA, 6, "KERNEL");
    program.sections.push_back({"next", std::string("32.dll\0", 7)});
    put(program.sections[0].data, 12, 0x1FFA, 4);
    std::string bytes = program.build();
    put(bytes, program.directory(1), 0x1000, 4);
    const ice::ProgramInfo info = read(bytes);
    ASSERT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(info.imports[0].name, "KERNEL32.dll");
}

// Windows doesn't find a function without an address.
TEST(ReadProgram, LeavesOutFunctionsThatDoNotExist)
{
    TestProgram program;
    program.exports = {{"one", ""}, {"two", ""}, {"", ""}};
    std::string bytes = program.build();
    EXPECT_EQ(read(bytes).exports.size(), 3U);
    const std::string address = to_bytes_of(0x1000, 4);
    const std::size_t list = bytes.rfind(address + address + address);
    ASSERT_NE(list, std::string::npos);
    put(bytes, list, 0, 4);
    put(bytes, list + 8, 0, 4);
    const std::vector<ice::ExportedFunction> expected{{"two", 6, ""}};
    EXPECT_EQ(read(bytes).exports, expected);
}

// Windows never looks at more than 16 lists, whatever the headers say.
TEST(ReadProgram, IsNotImpressedByTheNumberOfLists)
{
    TestProgram program = full_program();
    const ice::ProgramInfo expected = read(program.build());
    std::string bytes = program.build();
    put(bytes, program.directory(0) - 4, 0xFFFF'FFFF, 4);
    EXPECT_EQ(read(bytes), expected);
    put(bytes, program.directory(0) - 4, 1, 4);
    EXPECT_TRUE(read(bytes).imports.empty());
    EXPECT_EQ(read(bytes).exports, expected.exports);
}

TEST(ReadProgram, FindsHeadersInUnusualPlaces)
{
    TestProgram program;
    program.imports = {{"KERNEL32.dll", {"ReadFile"}}};
    const std::string good = program.build();
    ice::ProgramInfo expected = read(good);
    // They start later, and there is a gap in front of the table with the sections.
    std::string bytes = good;
    const std::size_t table = program.section(0);
    const std::string headers = good.substr(TestProgram::start, table - TestProgram::start) +
                                std::string(40, 'x') +
                                good.substr(table, 40 * expected.sections.size());
    constexpr std::size_t start = 0x200;
    bytes.replace(TestProgram::start, start - TestProgram::start,
                  std::string(start - TestProgram::start, 'x'));
    bytes.replace(start, headers.size(), headers);
    put(bytes, 60, start, 4);
    put(bytes, start + 20, table - TestProgram::start - 24 + 40, 2);
    expected.build.headers_start = start;
    EXPECT_EQ(read(bytes), expected);
}

TEST(ReadProgram, KnowsHowTheProgramWasBuilt)
{
    const TestProgram program;
    std::string bytes = program.build();
    constexpr std::size_t second = TestProgram::start + 24;
    put(bytes, second + 2, 14, 1);
    put(bytes, second + 3, 44, 1);
    put(bytes, second + 4, 0x2000, 4);
    put(bytes, second + 8, 0x3000, 4);
    put(bytes, second + 12, 0x4000, 4);
    put(bytes, second + 40, 10, 2);
    put(bytes, second + 42, 1, 2);
    put(bytes, second + 44, 3, 2);
    put(bytes, second + 46, 7, 2);
    put(bytes, second + 48, 6, 2);
    put(bytes, second + 50, 2, 2);
    put(bytes, second + 64, 12'345, 4);
    put(bytes, second + 70, 0x8160, 2);
    put(bytes, second + 72, 0x5'0020'0000, 8);
    const ice::BuildInfo expected{.linker = {14, 44},
                                  .windows = {10, 1},
                                  .subsystem = {6, 2},
                                  .own = {3, 7},
                                  .characteristics = 0x22,
                                  .protections = 0x8160,
                                  .headers_start = TestProgram::start,
                                  .headers_size = 0x400,
                                  .code_size = 0x2000,
                                  .data_size = 0x3000,
                                  .zeros_size = 0x4000,
                                  .stack_size = 0x5'0020'0000,
                                  .base = 0x1'4000'0000,
                                  .has_checksum = true};
    EXPECT_EQ(read(bytes).build, expected);

    TestProgram old;
    old.is_64_bit = false;
    const ice::BuildInfo build = read(old.build()).build;
    EXPECT_EQ(build.base, 0x40'0000U);
    EXPECT_EQ(build.stack_size, 0x10'0000U);
    EXPECT_FALSE(build.has_checksum);
}

// Microsoft's linker writes down its tools, and hides them a little. A tool is a kind and a
// version.
std::string with_tools(const std::vector<std::uint32_t>& tools, const std::string& last_word,
                       const std::string& before = {})
{
    constexpr std::uint32_t key = 0x9ABC'DEF1;
    std::string list = before + to_bytes_of(0x536E'6144 ^ key, 4); // DanS
    for (int i = 0; i < 3; ++i) {
        list += to_bytes_of(key, 4);
    }
    for (const std::uint32_t tool : tools) {
        list += to_bytes_of(tool ^ key, 4) + to_bytes_of(1 ^ key, 4);
    }
    list += last_word + to_bytes_of(key, 4);

    // The real headers have to make room for this.
    constexpr std::size_t start = 0x200;
    const TestProgram program;
    std::string bytes = program.build();
    const std::string headers =
        bytes.substr(TestProgram::start, program.section(1) - TestProgram::start);
    bytes.replace(start, headers.size(), headers);
    list.resize(start - TestProgram::start);
    bytes.replace(TestProgram::start, list.size(), list);
    put(bytes, 60, start, 4);
    return bytes;
}

TEST(ReadProgram, KnowsTheToolsOfMicrosoftsLinker)
{
    EXPECT_EQ(read(TestProgram{}.build()).build.tool_count, 0U);

    const std::string good = with_tools({0x0101'7A40, 0x0105'87F8, 0x0102'7A40}, "Rich");
    EXPECT_EQ(read(good).build.tool_count, 3U);
    EXPECT_EQ(read(good).build.newest_tool, 0x87F8U);
    EXPECT_EQ(read(with_tools({}, "Rich")).build.tool_count, 0U);
    EXPECT_EQ(read(with_tools({0x0101'7A40}, "Rice")).build.tool_count, 0U);
}

// The learned model knows such programs from pefile, so this has to find the same nonsense.
TEST(ReadProgram, FindsTheSameToolsAsPefileInAStrangeList)
{
    const std::vector<std::uint32_t> tools{0x0101'7A40, 0x0105'87F8, 0x0102'7A40};
    std::string bytes = with_tools(tools, "Rich");
    put(bytes, 0x80, 0, 4); // no DanS, but nobody looks at that
    EXPECT_EQ(read(bytes).build.tool_count, 3U);

    // Now it starts in the middle of a line, and counts the lines from there.
    const ice::BuildInfo later = read(with_tools(tools, "Rich", "1234")).build;
    EXPECT_EQ(later.tool_count, 4U);
    EXPECT_EQ(later.newest_tool, 1U);
    EXPECT_EQ(read(with_tools(tools, "Rich", "1")).build.tool_count, 0U);

    // The word can also be in the first of the real headers, but not in the second one.
    const std::string none = with_tools({}, "Rice");
    bytes = none;
    bytes.replace(0x200 + 16, 4, "Rich");
    EXPECT_EQ(read(bytes).build.tool_count, (0x210U - 0x90) / 8);
    bytes = none;
    bytes.replace(0x200 + 24 + 44, 4, "Rich");
    EXPECT_EQ(read(bytes).build.tool_count, 0U);

    // If the real headers start early, there is no room for a list.
    const TestProgram program;
    bytes = program.build();
    const std::string headers =
        bytes.substr(TestProgram::start, program.section(1) - TestProgram::start);
    bytes.replace(0x40, headers.size(), headers);
    put(bytes, 60, 0x40, 4);
    bytes.replace(0x300, 4, "Rich");
    EXPECT_EQ(read(bytes).build.headers_start, 0x40U);
    EXPECT_EQ(read(bytes).build.tool_count, 0U);
}

// If the sections have to share pages in memory, Windows takes the whole file as it is. So it
// also finds what isn't in any section.
TEST(ReadProgram, ReadsSmallDrivers)
{
    TestProgram program;
    program.sections = {{".text", std::string(0x100, '\0'), TestProgram::can_run}};
    std::string bytes = program.build() + std::string(0x200, '\0');
    put(bytes, TestProgram::start + 24 + 32, 0x20, 4);
    put(bytes, TestProgram::start + 24 + 36, 0x20, 4);
    put(bytes, TestProgram::start + 24 + 68, 1, 2);
    put(bytes, program.section(0) + 12, 0x400, 4); // the same in memory as in the file
    put(bytes, program.directory(1), 0x500, 4);
    put(bytes, 0x500 + 12, 0x600, 4);
    put(bytes, 0x500 + 16, 0x620, 4);
    bytes.replace(0x600, 12, "ntoskrnl.exe");
    put(bytes, 0x620, 0x640, 8);
    bytes.replace(0x642, 8, "DbgPrint");
    const ice::ProgramInfo info = read(bytes);
    ASSERT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(info.imports[0].name, "ntoskrnl.exe");
    EXPECT_EQ(names_of(info.imports[0]), Names{"DbgPrint"});
}

// The file can be longer than the part that Windows takes.
TEST(ReadProgram, KnowsWhereASmallDriverEnds)
{
    TestProgram program;
    std::string bytes = program.build();
    bytes.resize(0x1100);
    bytes += std::string(12, '\0') + to_bytes_of(0x300, 4) + to_bytes_of(0x310, 4);
    bytes.resize(0x1200);
    bytes.replace(0x300, 9, "hal.dll\0\x07", 9);
    put(bytes, 0x310, 0x8000'0000'0000'0007, 8);
    put(bytes, TestProgram::start + 24 + 32, 0x200, 4);
    put(bytes, TestProgram::start + 24 + 68, 1, 2);
    put(bytes, program.section(0) + 12, 0x400, 4);
    put(bytes, program.directory(1), 0x1100, 4);

    put(bytes, TestProgram::start + 24 + 56, 0x1200, 4);
    EXPECT_EQ(read(bytes).imports.size(), 1U);
    put(bytes, TestProgram::start + 24 + 56, 0x1000, 4);
    EXPECT_TRUE(read(bytes).imports.empty());
}

// Libraries for .NET on Linux have small steps too, but .NET loads them section by section.
TEST(ReadProgram, ReadsLibrariesForDotNetOnOtherSystems)
{
    TestProgram program;
    program.imports = {{"KERNEL32.dll", {"ReadFile"}}};
    std::string bytes = program.build();
    const ice::ProgramInfo expected = read(bytes);
    put(bytes, TestProgram::start + 24 + 32, 0x200, 4);
    EXPECT_EQ(read(bytes).imports, expected.imports);
    EXPECT_EQ(read(bytes).problems, Problems{});
}

// From here on, something is wrong with the program.

TEST(ReadProgram, SaysWhyItCannotReadAFile)
{
    EXPECT_EQ(why_not(""), "it doesn't start like a Windows program");
    EXPECT_EQ(why_not("MZ"), "it doesn't start like a Windows program");
    EXPECT_EQ(why_not(std::string(100, 'x')), "it doesn't start like a Windows program");
    EXPECT_EQ(why_not("MZ" + std::string(100, '\0')), "its headers are missing");
    EXPECT_EQ(why_not("MZ" + std::string(100, '\xFF')), "its headers are missing");

    std::string program = TestProgram().build();
    EXPECT_EQ(why_not(program), "");
    EXPECT_EQ(why_not(program.substr(0, TestProgram::start + 24 + 100)),
              "the file ends in the middle of its headers");
    put(program, TestProgram::start + 24, 0x107, 2);
    EXPECT_EQ(why_not(program), "its headers have a format that ICE doesn't know");
}

TEST(ReadProgram, NoticesThatAPartIsMissing)
{
    TestProgram program = full_program();
    program.overlay.clear();
    program.signature.clear();
    const std::string good = program.build();
    EXPECT_EQ(read(good).problems, Problems{});
    const ice::ProgramInfo info = read(std::string_view(good).substr(0, good.size() - 1));
    EXPECT_EQ(info.problems, Problems{ProgramProblem::file_ends_early});
    EXPECT_EQ(info.sections.back().in_file.size, 511U) << "only what is really there";
}

// Whatever is left still counts.
TEST(ReadProgram, ReadsEverythingElseIfOneListIsDamaged)
{
    TestProgram program = full_program();
    const std::string good = program.build();
    const ice::ProgramInfo expected = read(good);

    std::string bytes = good;
    put(bytes, program.directory(1), 0x7000'0000, 4);
    ice::ProgramInfo info = read(bytes);
    EXPECT_EQ(info.problems, Problems{ProgramProblem::imports_damaged});
    ASSERT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(info.imports[0], expected.imports[2]) << "the delayed ones have their own list";
    EXPECT_EQ(info.exports, expected.exports);

    bytes = good;
    put(bytes, program.directory(0), 0x7000'0000, 4);
    info = read(bytes);
    EXPECT_EQ(info.problems, Problems{ProgramProblem::exports_damaged});
    EXPECT_EQ(info.imports, expected.imports);
    EXPECT_TRUE(info.exports.empty());
}

TEST(ReadProgram, StopsAtTheLimits)
{
    TestProgram program;
    program.imports = {{"a.dll", {"one", "two", "three", "four"}}};
    program.exports = {{"five", ""}, {"six", ""}, {"seven", ""}};
    const std::string bytes = program.build();
    EXPECT_EQ(read(bytes).problems, Problems{});

    // The name of the library counts too.
    const ice::ProgramInfo few = read(bytes, {.functions = 3});
    EXPECT_EQ(few.problems, Problems{ProgramProblem::too_many_functions});
    EXPECT_EQ(names_of(few.imports.at(0)), (Names{"one", "two"}));
    EXPECT_EQ(few.exports.size(), 3U);

    const ice::ProgramInfo short_text = read(bytes, {.text = 15});
    EXPECT_EQ(short_text.problems, Problems{ProgramProblem::too_many_functions});
    EXPECT_EQ(names_of(short_text.imports.at(0)), (Names{"one", "two"}));

    program.sections.resize(5, {"more", "data"});
    const ice::ProgramInfo sections = read(program.build(), {.sections = 4});
    EXPECT_EQ(sections.problems.at(0), ProgramProblem::too_many_sections);
    EXPECT_EQ(sections.sections.size(), 4U);

    EXPECT_THROW((void)read(bytes, {.reads = 0}), ice::DamagedData);
}

// Every name is far away from the last one, so ICE has to get each of them on its own.
TEST(ReadProgram, DoesNotJumpAroundForever)
{
    TestProgram program;
    std::string data(4 * 1024 * 1024, '\0');
    put(data, 12, 0x1020, 4);
    put(data, 16, 0x1100, 4);
    data.replace(0x20, 5, "a.dll");
    for (std::size_t i = 0; i < 100; ++i) {
        const std::size_t place = 0x10000 + i * 0x8000;
        put(data, 0x100 + 8 * i, 0x1000 + place, 8);
        data.replace(place + 2, 4, "name");
    }
    program.sections = {{".data", std::move(data)}};
    std::string bytes = program.build();
    put(bytes, program.directory(1), 0x1000, 4);
    EXPECT_EQ(read(bytes).imports.at(0).functions.size(), 100U);
    const ice::ProgramInfo info = read(bytes, {.reads = 50});
    EXPECT_EQ(info.problems, Problems{ProgramProblem::too_many_functions});
    EXPECT_LT(info.imports.at(0).functions.size(), 50U);
}

TEST(ReadProgram, ReadsALongListInOneGo)
{
    TestProgram program;
    program.imports = {{"a.dll", {}}};
    for (int i = 0; i < 20'000; ++i) {
        program.imports[0].functions.push_back("a_function_with_number_" + std::to_string(i));
    }
    const std::string bytes = program.build();
    CountingContents contents(bytes);
    EXPECT_EQ(read_program(contents).imports.at(0).functions.size(), 20'000U);
    EXPECT_LT(contents.bytes_read, 3 * bytes.size());
}

// There can't be more, because nobody can ask for a higher number.
TEST(ReadProgram, NoticesMoreFunctionsThanThereCanBe)
{
    TestProgram program;
    program.exports.resize(65'536);
    EXPECT_EQ(read(program.build(), {.functions = 100'000}).problems, Problems{});
    program.exports.resize(65'537);
    const ice::ProgramInfo info = read(program.build(), {.functions = 100'000});
    EXPECT_EQ(info.problems, Problems{ProgramProblem::too_many_functions});
    EXPECT_EQ(info.exports.size(), 65'536U);
}

TEST(ReadProgram, DoesNotAcceptAFunctionWithoutAName)
{
    TestProgram program;
    program.imports = {{"a.dll", {"one", "", "three"}}};
    const ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.problems, Problems{ProgramProblem::imports_damaged});
    EXPECT_EQ(names_of(info.imports.at(0)), Names{"one"});
}

// Every entry of this list is valid, and it goes on until the end of a huge section.
TEST(ReadProgram, DoesNotFollowAnEndlessList)
{
    TestProgram program;
    std::string library = to_bytes_of(0, 12) + to_bytes_of(0x1F00, 4) + to_bytes_of(0x1F40, 4);
    std::string data;
    while (data.size() + library.size() < 0xF00) {
        data += library;
    }
    data.resize(0xF00);
    data += "a.dll";
    data.resize(0xF40);
    while (data.size() < 8 * 1024 * 1024) {
        data += to_bytes_of(0x8000'0000'0000'0001, 8);
    }
    program.sections = {{".data", data}};
    std::string bytes = program.build();
    put(bytes, program.directory(1), 0x1000, 4);
    const ice::ProgramInfo info = read(bytes);
    EXPECT_EQ(info.problems, Problems{ProgramProblem::too_many_functions});
    EXPECT_EQ(info.imports.size(), 1U);
    EXPECT_EQ(info.imports.at(0).functions.size(), 65'535U);
}

TEST(ReadProgram, CutsOffAnEndlessName)
{
    TestProgram program;
    program.imports = {{std::string(100'000, 'n') + ".dll", {"one"}}};
    const ice::ProgramInfo info = read(program.build());
    EXPECT_EQ(info.imports.at(0).name, std::string(4096, 'n') + "...");
    EXPECT_EQ(names_of(info.imports.at(0)), Names{"one"});
    EXPECT_EQ(info.problems, Problems{});
}

// All sections can say that they are the same large part of the file.
TEST(ReadProgram, DoesNotMeasureTheSameBytesForever)
{
    TestProgram program;
    program.sections = {{"large", std::string(1024 * 1024, 'x')}};
    program.sections.resize(500, {"more", ""});
    std::string bytes = program.build();
    for (std::size_t i = 1; i < 500; ++i) {
        bytes.replace(program.section(i) + 16, 8, bytes.substr(program.section(0) + 16, 8));
    }
    CountingContents contents(bytes);
    const ice::ProgramInfo info = read_program(contents, {.measured = 5'000'000});
    EXPECT_LT(contents.bytes_read, 6'000'000U);
    // It still looks at a piece of every section.
    ASSERT_EQ(info.sections.size(), 500U);
    for (const ice::ProgramSection& section : info.sections) {
        ASSERT_EQ(section.entropy, 0.0);
    }
    EXPECT_NO_THROW((void)read(bytes, {.measured = 1}));
}

TEST(ReadProgram, TakesPiecesFromAllOverALargeSection)
{
    // Only the middle is random. Looking at the start alone would miss that.
    std::string data(12 * 1024 * 1024, '\0');
    for (std::size_t i = 4 * 1024 * 1024; i < 8 * 1024 * 1024; ++i) {
        data[i] = static_cast<char>(i * 2'654'435'761U >> 13);
    }
    TestProgram program;
    program.sections = {{"large", data}};
    const std::string bytes = program.build();
    const double exact =
        read(bytes, {.measured_per_section = everything}).sections[0].entropy.value();
    CountingContents contents(bytes);
    const ice::ProgramInfo info = read_program(contents, {.measured_per_section = 2 * 1024 * 1024});
    EXPECT_NEAR(info.sections[0].entropy.value(), exact, 0.2);
    EXPECT_GT(exact, 2U);
    EXPECT_LT(contents.bytes_read, 3 * 1024 * 1024);
}

// The rest are attacks without a plan. Nothing here may crash, take forever or give an answer
// that ICE wouldn't accept from the worker.

namespace {

void attack_with(const std::string& bytes)
{
    CountingContents contents(bytes);
    ice::FileReport report;
    try {
        report.program = read_program(contents);
        report.signs = find_signs(*report.program);
        report.learned = ask_model(*report.program);
    } catch (const ice::DamagedData& error) {
        report.program_problem = error.what();
    }
    ASSERT_LT(contents.reads, 1000U) << "for a file with " << bytes.size() << " bytes";
    const std::vector<std::uint8_t> message = to_bytes(ice::WorkerAnswer(report));
    const ice::WorkerAnswer answer = ice::read_worker_answer(message);
    ASSERT_EQ(std::get<ice::FileReport>(answer).program, report.program);
    ASSERT_EQ(std::get<ice::FileReport>(answer).signs, report.signs);
    ASSERT_EQ(std::get<ice::FileReport>(answer).learned, report.learned);
}

} // namespace

TEST(AttackProgramReader, FileThatEndsAnywhere)
{
    for (const bool is_64_bit : {true, false}) {
        TestProgram program = full_program();
        program.is_64_bit = is_64_bit;
        const std::string good = program.build();
        for (std::size_t size = 0; size <= good.size(); ++size) {
            ASSERT_NO_FATAL_FAILURE(attack_with(good.substr(0, size))) << size;
        }
    }
}

TEST(AttackProgramReader, ExtremeNumbersEverywhere)
{
    constexpr std::array<std::uint32_t, 7> numbers{0,           1,           0xFF,       0x1000,
                                                   0x7FFF'FFFF, 0x8000'0000, 0xFFFF'FFFF};
    for (const bool is_64_bit : {true, false}) {
        TestProgram program = full_program();
        program.is_64_bit = is_64_bit;
        const std::string good = program.build();
        const std::size_t headers = program.section(5);
        for (std::size_t place = 0; place + 4 <= good.size(); ++place) {
            const bool is_filling = good.find_first_not_of(good[place], place) >= place + 4;
            if (place > headers && is_filling) {
                continue;
            }
            for (const std::uint32_t number : numbers) {
                for (const std::size_t size : {2U, 4U}) {
                    std::string bytes = good;
                    put(bytes, place, number, size);
                    ASSERT_NO_FATAL_FAILURE(attack_with(bytes))
                        << number << " with " << size << " bytes at " << place;
                }
            }
        }
    }
}
