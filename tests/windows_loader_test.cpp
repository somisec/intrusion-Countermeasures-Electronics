// SPDX-License-Identifier: GPL-3.0-or-later
//
// The parser has to see the same as Windows, also in a program with strange headers. Otherwise,
// malware could show ICE harmless functions and use other ones. So this test asks Windows: it
// starts such programs, and compares what Windows does with what ICE finds in them.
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

enum class Layout {
    normal,
    many_sections, // 3,000, and the lists are in the last one
    small_steps,   // both sections share a page in memory
};

// A program that only calls ExitProcess(42). If Windows doesn't find this function in the lists,
// the program can't end that way.
class SmallestProgram {
public:
    // Where things are in the section with the lists.
    static constexpr std::uint32_t libraries = 0x20;
    static constexpr std::uint32_t first_list = 0x80; // of the functions
    static constexpr std::uint32_t second_list = 0xA0;
    static constexpr std::uint32_t function = 0xC0;
    static constexpr std::uint32_t library = 0xE0;
    static constexpr std::uint32_t missing_library = 0x100;
    static constexpr std::uint32_t empty_list = 0x120;
    static constexpr std::uint32_t wrong_list = 0x140;
    static constexpr std::uint32_t missing_function = 0x160;

    SmallestProgram(bool is_64_bit, Layout layout) : size_of_entry_(is_64_bit ? 8 : 4)
    {
        std::string code(16, '\xCC');
        if (is_64_bit) { // sub rsp, 40; mov ecx, 42; call [address of the function]
            code += "\x48\x83\xEC\x28\xB9\x2A" + std::string(3, '\0') + "\xFF\x15";
        } else { // push 42; call [address of the function]
            code += "\x6A\x2A\xFF\x15";
        }
        const std::size_t end_of_code = code.size() + 4;
        program_.is_64_bit = is_64_bit;
        program_.sections = {{".text", code, TestProgram::can_run}};
        if (layout == Layout::many_sections) {
            program_.sections.resize(2999, {"empty", "", TestProgram::can_read, 0x1000});
        }
        program_.sections.push_back({"lists", std::string(0x200, '\0'), TestProgram::can_write});
        program_.overlay = std::string(1024, '\0'); // so a section can seem to start later
        lists_ = program_.sections.size() - 1;
        bytes = program_.build();
        if (layout == Layout::small_steps) {
            put_in_headers(32, 0x200);
            put_in_headers(36, 0x200);
            put_in_headers(16, 0x410);
            put(bytes, program_.section(0) + 12, 0x400, 4);
            put(bytes, program_.section(1) + 12, 0x600, 4);
        }

        put(bytes, program_.directory(1), address(libraries), 4);
        set_library(0, address(first_list), address(library), address(second_list));
        set_entry(first_list, address(function));
        set_entry(second_list, address(function));
        set_entry(wrong_list, address(missing_function));
        write(place(function) + 2, "ExitProcess");
        write(place(missing_function) + 2, "NoSuchFunction");
        write(place(library), "KERNEL32.dll");
        write(place(missing_library), "no-such-library.dll");

        const std::size_t code_in_file = number_at(bytes, program_.section(0) + 20);
        const std::uint32_t after_call =
            number_at(bytes, program_.section(0) + 12) + static_cast<std::uint32_t>(end_of_code);
        put(bytes, code_in_file + end_of_code - 4,
            is_64_bit ? address(second_list) - after_call : 0x40'0000 + address(second_list), 4);
    }

    // Of something in the section with the lists: in memory, and in the file.
    [[nodiscard]] std::uint32_t address(std::uint32_t offset) const
    {
        return number_at(bytes, program_.section(lists_) + 12) + offset;
    }
    [[nodiscard]] std::size_t place(std::uint32_t offset) const
    {
        return number_at(bytes, program_.section(lists_) + 20) + offset;
    }

    void set_library(std::size_t number, std::uint32_t first, std::uint32_t name,
                     std::uint32_t second)
    {
        const std::size_t line = place(libraries) + 20 * number;
        put(bytes, line, first, 4);
        put(bytes, line + 12, name, 4);
        put(bytes, line + 16, second, 4);
    }
    void set_entry(std::uint32_t list, std::uint32_t name) { put(bytes, place(list), name, 4); }
    void set_size_of_lists(std::uint32_t size)
    {
        put(bytes, program_.section(lists_) + 16, size, 4);
    }
    void set_number_of_directories(std::uint32_t number)
    {
        put(bytes, program_.directory(0) - 4, number, 4);
    }
    void put_in_headers(std::size_t offset, std::uint32_t number)
    {
        put(bytes, TestProgram::start + 24 + offset, number, 4);
    }
    void write(std::size_t place, const std::string& text)
    {
        bytes.replace(place, text.size(), text);
    }

    // Tells Windows where the addresses of the functions belong.
    void name_the_addresses()
    {
        put(bytes, program_.directory(12), address(second_list), 4);
        put(bytes, program_.directory(12) + 4, 2 * size_of_entry_, 4);
    }
    void move_libraries_to_the_headers()
    {
        write(0x300, bytes.substr(place(libraries), 40));
        write(place(libraries), std::string(40, '\0'));
        put(bytes, program_.directory(1), 0x300, 4);
    }
    void move_the_headers()
    {
        const std::size_t length = program_.section(2) - TestProgram::start;
        const std::string headers = bytes.substr(TestProgram::start, length);
        write(TestProgram::start, std::string(length, '\0'));
        write(0x200, headers);
        put(bytes, 60, 0x200, 4);
    }
    void start_the_sections_later()
    {
        for (const std::size_t number : {std::size_t{0}, lists_}) {
            const std::size_t start = program_.section(number) + 20;
            put(bytes, start, number_at(bytes, start) + 0x1FF, 4);
        }
    }

    std::string bytes;

private:
    TestProgram program_;
    std::size_t size_of_entry_;
    std::size_t lists_ = 0; // the number of that section
};

struct Oddity {
    std::string name;
    std::function<void(SmallestProgram&)> change;
    Layout layout = Layout::normal;
};

std::vector<Oddity> all_oddities()
{
    using Program = SmallestProgram;
    const auto nothing = [](Program&) {};
    const auto first_list_at = [](std::uint32_t address) {
        return [address](Program& program) {
            program.set_library(0, address, program.address(Program::library),
                                program.address(Program::second_list));
        };
    };
    const auto library_in_front = [](auto first, auto name, auto second) {
        return [=](Program& program) {
            const auto address = [&program](std::uint32_t offset) {
                return offset != 0 ? program.address(offset) : 0;
            };
            program.set_library(0, address(first), address(name), address(second));
            program.set_library(1, address(Program::first_list), address(Program::library),
                                address(Program::second_list));
        };
    };
    return {
        {"nothing strange", nothing},
        {"3,000 sections", nothing, Layout::many_sections},
        {"sections that share a page", nothing, Layout::small_steps},
        {"sections that seem to start later in the file",
         [](Program& program) { program.start_the_sections_later(); }},
        {"headers that start later", [](Program& program) { program.move_the_headers(); }},

        {"the libraries are just behind the end of their section",
         [](Program& program) { program.set_size_of_lists(Program::libraries); }},
        {"the libraries start with the last byte of their section",
         [](Program& program) { program.set_size_of_lists(Program::libraries + 1); }},
        {"the libraries are behind their section, but the headers name the addresses",
         [](Program& program) {
             program.set_size_of_lists(1);
             program.name_the_addresses();
         }},
        {"the libraries are in the headers",
         [](Program& program) { program.move_libraries_to_the_headers(); }},
        {"the libraries are in the headers, which name the addresses",
         [](Program& program) {
             program.move_libraries_to_the_headers();
             program.name_the_addresses();
         }},
        {"the same, but with too few directories",
         [](Program& program) {
             program.move_libraries_to_the_headers();
             program.name_the_addresses();
             program.set_number_of_directories(12);
         }},
        {"only one directory", [](Program& program) { program.set_number_of_directories(1); }},
        {"billions of directories",
         [](Program& program) { program.set_number_of_directories(0xFFFF'FFFF); }},

        {"no first list", first_list_at(0)},
        {"the first list is empty, and in the headers", first_list_at(0x3F0)},
        {"the first list is in the headers, and the second one is nonsense",
         [&](Program& program) {
             program.write(0x300, program.bytes.substr(program.place(Program::first_list), 16));
             program.set_library(0, 0x300, program.address(Program::library),
                                 program.address(Program::second_list));
             program.set_entry(Program::second_list, 0x7FFF'FFF0);
         }},
        {"the first list is just inside of the program", first_list_at(0x2FF0)},
        {"the first list is just outside of the program", first_list_at(0x3001)},
        {"the first list is far away", first_list_at(0xFFFF'FFFF)},
        {"the first list has another function",
         [](Program& program) {
             program.set_entry(Program::first_list, program.address(Program::missing_function));
         }},
        {"the first list has another function, but is outside of the program",
         [](Program& program) {
             program.set_library(0, program.address(Program::wrong_list),
                                 program.address(Program::library),
                                 program.address(Program::second_list));
             program.put_in_headers(56, program.address(1)); // the size in memory
         }},
        {"the second list is empty",
         [](Program& program) { program.set_entry(Program::second_list, 0); }},
        {"the second list is nonsense",
         [](Program& program) { program.set_entry(Program::second_list, 0x7FFF'FFF0); }},

        {"a missing library in front, and its second list is empty",
         library_in_front(Program::wrong_list, Program::missing_library, Program::empty_list)},
        {"a missing library in front, and both lists are empty",
         library_in_front(0U, Program::missing_library, Program::empty_list)},
        {"a missing library in front, with both lists",
         library_in_front(Program::wrong_list, Program::missing_library, Program::wrong_list)},
        {"a library without a name in front",
         library_in_front(Program::first_list, 0U, Program::second_list)},
        {"a library without a second list in front",
         library_in_front(Program::first_list, Program::library, 0U)},
        {"a missing library behind the end",
         [](Program& program) {
             program.set_library(2, program.address(Program::wrong_list),
                                 program.address(Program::missing_library),
                                 program.address(Program::wrong_list));
         }},
    };
}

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
    std::string result = "it doesn't end";
    if (WaitForSingleObject(started.hProcess, 20'000) == WAIT_OBJECT_0) {
        DWORD code = 0;
        GetExitCodeProcess(started.hProcess, &code);
        result = "it ends with " + std::to_string(code);
    } else {
        TerminateProcess(started.hProcess, 1);
    }
    CloseHandle(started.hThread);
    CloseHandle(started.hProcess);
    return result;
}

bool is_set(const wchar_t* variable)
{
    return GetEnvironmentVariableW(variable, nullptr, 0) != 0;
}

class WindowsLoader : public TempFolder {};

TEST_F(WindowsLoader, SeesTheSameAsIce)
{
    // Security programs don't like tiny programs like these. So they only run where nobody gets
    // a fright from a warning, unless somebody asks for it. Wine has a loader of its own, and
    // doesn't agree with Windows about some of them.
    if (!is_set(L"GITHUB_ACTIONS") && !is_set(L"ICE_TEST_LOADER")) {
        GTEST_SKIP() << "set ICE_TEST_LOADER=1 to start a few strange programs";
    }
    // If ICE saw anything more than this, Windows would complain about it.
    const std::vector<ice::ImportedLibrary> only_the_right_function{
        {"KERNEL32.dll", false, {{"ExitProcess", 0}}}};

    int number = 0;
    for (const bool is_64_bit : {true, false}) {
        for (const Oddity& oddity : all_oddities()) {
            SmallestProgram program(is_64_bit, oddity.layout);
            oddity.change(program);
            // Windows can still have the last file in use, so every program gets its own.
            const std::wstring name = std::to_wstring(++number) + L".exe";
            const std::string result = run(write(name, program.bytes));

            ice::MemoryContents contents(
                {reinterpret_cast<const std::uint8_t*>(program.bytes.data()),
                 program.bytes.size()});
            const ice::ProgramInfo info = read_program(contents);
            EXPECT_EQ(info.imports == only_the_right_function, result == "it ends with 42")
                << oddity.name << (is_64_bit ? ", 64-bit: " : ", 32-bit: ") << result;
            EXPECT_FALSE(result.starts_with("Windows refuses")) << oddity.name << ": " << result;
            if (oddity.name == "nothing strange") {
                ASSERT_EQ(result, "it ends with 42");
            }
        }
    }
}

} // namespace
