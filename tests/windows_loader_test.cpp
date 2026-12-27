// SPDX-License-Identifier: GPL-3.0-or-later
//
// The tests for the parser say that Windows accepts all kinds of strange programs. Here, Windows
// has to prove it: it starts some of them, and ICE has to find the same functions in there.
#include "ice/contents.h"
#include "ice/program_reader.h"

#include "temp_folder.h"
#include "test_program.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace {

std::uint32_t number_at(const std::string& bytes, std::size_t place)
{
    std::uint32_t number = 0;
    for (std::size_t i = 4; i > 0; --i) {
        number = number << 8 | static_cast<std::uint8_t>(bytes.at(place + i - 1));
    }
    return number;
}

// A program that only calls ExitProcess(42). Windows has to find that function in the list, or
// the program can't end this way.
struct SmallestProgram {
    TestProgram layout;
    std::string bytes;
    std::size_t line = 0; // the one about KERNEL32.dll, as a place in the file

    SmallestProgram()
    {
        // sub rsp, 40; mov ecx, 42; call [address of the function], which comes in below
        const std::string code = std::string(16, '\xCC') + "\x48\x83\xEC\x28\xB9\x2A" +
                                 std::string(3, '\0') + "\xFF\x15" + std::string(4, '\0');
        layout.sections = {{".text", code, TestProgram::can_run}};
        layout.imports = {{"KERNEL32.dll", {"ExitProcess"}}};
        layout.overlay = std::string(1024, '\0'); // so a section can seem to start later
        bytes = layout.build();
        line = number_at(bytes, layout.directory(1)) - 0x2000 + 0x600;
        const std::uint32_t function = number_at(bytes, line + 16);
        const std::uint32_t after_call = 0x1000 + static_cast<std::uint32_t>(code.size());
        put(bytes, 0x400 + code.size() - 4, function - after_call, 4);
        // Windows writes the address of the function into this section.
        put(bytes, layout.section(1) + 36, TestProgram::can_write, 4);
        put(bytes, TestProgram::start + 24 + 72, 0x10'0000, 8); // memory for the program
        put(bytes, TestProgram::start + 24 + 80, 0x1000, 8);
        put(bytes, TestProgram::start + 24 + 88, 0x10'0000, 8);
        put(bytes, TestProgram::start + 24 + 96, 0x1000, 8);
    }
};

// Gives the exit code, or the error if Windows doesn't start the program.
std::string run(const std::filesystem::path& path)
{
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION started{};
    if (!CreateProcessW(path.c_str(), nullptr, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                        nullptr, &startup, &started)) {
        return "Windows refuses it with the error " + std::to_string(GetLastError());
    }
    DWORD code = 0;
    if (WaitForSingleObject(started.hProcess, 20'000) != WAIT_OBJECT_0) {
        TerminateProcess(started.hProcess, 1);
        return "it doesn't end";
    }
    GetExitCodeProcess(started.hProcess, &code);
    CloseHandle(started.hThread);
    CloseHandle(started.hProcess);
    return "it ends with " + std::to_string(code);
}

bool is_set(const wchar_t* variable)
{
    return GetEnvironmentVariableW(variable, nullptr, 0) != 0;
}

using Change = std::function<void(SmallestProgram&)>;

const std::vector<std::pair<std::string, Change>> oddities{
    {"nothing strange", [](SmallestProgram&) {}},
    {"the sections seem to start later in the file",
     [](SmallestProgram& program) {
         put(program.bytes, program.layout.section(0) + 20, 0x400 + 0x1FF, 4);
         put(program.bytes, program.layout.section(1) + 20, 0x600 + 0x1FF, 4);
     }},
    {"the list is behind the end of its section",
     [](SmallestProgram& program) { put(program.bytes, program.layout.section(1) + 16, 1, 4); }},
    {"the first list of functions is missing",
     [](SmallestProgram& program) { put(program.bytes, program.line, 0, 4); }},
    {"the first list of functions is in the headers",
     [](SmallestProgram& program) { put(program.bytes, program.line, 0x3FF, 4); }},
    {"the first list of functions is outside of the program",
     [](SmallestProgram& program) { put(program.bytes, program.line, 0x7FFF'0000, 4); }},
    {"after the end, there is a library that doesn't exist",
     [](SmallestProgram& program) {
         put(program.bytes, program.line + 20 + 12, number_at(program.bytes, program.line + 12) + 1,
             4); // ERNEL32.dll
     }},
    {"there seem to be billions of lists",
     [](SmallestProgram& program) {
         put(program.bytes, program.layout.directory(0) - 4, 0xFFFF'FFFF, 4);
     }},
};

class WindowsLoader : public TempFolder {};

TEST_F(WindowsLoader, SeesTheSameAsIce)
{
    // Security programs don't like tiny programs like these. So they only run where nobody gets
    // a fright from a warning, unless somebody asks for it. Wine disagrees with Windows about two
    // of them.
    if (!is_set(L"GITHUB_ACTIONS") && !is_set(L"ICE_TEST_LOADER")) {
        GTEST_SKIP() << "set ICE_TEST_LOADER=1 to start a few strange programs";
    }
    for (const auto& [name, change] : oddities) {
        SmallestProgram program;
        change(program);
        EXPECT_EQ(run(write(L"program.exe", program.bytes)), "it ends with 42") << name;

        ice::MemoryContents contents(
            {reinterpret_cast<const std::uint8_t*>(program.bytes.data()), program.bytes.size()});
        const ice::ProgramInfo info = read_program(contents);
        ASSERT_EQ(info.imports.size(), 1U) << name;
        EXPECT_EQ(info.imports[0].name, "KERNEL32.dll") << name;
        ASSERT_EQ(info.imports[0].functions.size(), 1U) << name;
        EXPECT_EQ(info.imports[0].functions[0].name, "ExitProcess") << name;
    }
}

} // namespace
