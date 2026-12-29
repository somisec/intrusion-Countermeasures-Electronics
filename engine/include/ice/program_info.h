// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ice {

// What is inside a Windows program, as far as ICE can tell without starting it. The format is
// called PE, for Portable Executable, and DLLs and drivers have it too.
//
// All of this comes from the file. Whoever has made it can write anything in there, so nothing
// here proves that a program is harmless.

enum class Processor : std::uint8_t { other, x86, x64, arm, arm64 };
inline constexpr Processor last_processor = Processor::arm64;

enum class ProgramKind : std::uint8_t {
    other,
    window,   // a normal program
    terminal, // runs in a terminal, like ice.exe
    library,  // a DLL
    driver,   // or one of the few programs that Windows itself starts very early
    firmware, // runs before Windows does
};
inline constexpr ProgramKind last_program_kind = ProgramKind::firmware;

// A part of the file. The size is 0 if it isn't there.
struct FilePart {
    std::uint64_t start = 0;
    std::uint64_t size = 0;

    bool operator==(const FilePart&) const = default;
};

// Windows loads a program section by section: the code, the texts, the pictures and so on.
struct ProgramSection {
    std::string name;
    FilePart in_file;
    std::uint32_t address = 0;     // in memory, counted from the start of the program
    std::uint32_t memory_size = 0; // can be more than there is in the file. The rest is zeros
    bool can_read = false;
    bool can_write = false;
    bool can_run = false;

    // How random the bytes in the file are, from 0 to 8. Compressed or encrypted data is close
    // to 8. Nothing if there are no bytes, or far too many.
    std::optional<double> entropy;

    bool operator==(const ProgramSection&) const = default;
};

// A function from a library. Some only have a number there.
struct ImportedFunction {
    std::string name; // empty if the program asks for the number
    std::uint16_t number = 0;

    bool operator==(const ImportedFunction&) const = default;
};

struct ImportedLibrary {
    std::string name;
    bool delayed = false; // Windows only loads it once the program needs it
    std::vector<ImportedFunction> functions;

    bool operator==(const ImportedLibrary&) const = default;
};

// A function that other programs can use.
struct ExportedFunction {
    std::string name; // empty if it only has a number
    std::uint32_t number = 0;
    std::string forwarded_to; // such as "NTDLL.RtlAllocateHeap", if it's really over there

    bool operator==(const ExportedFunction&) const = default;
};

// What ICE couldn't read, or not completely, and what doesn't make sense.
enum class ProgramProblem : std::uint8_t {
    file_ends_early,
    too_many_sections,
    imports_damaged,
    exports_damaged,
    too_many_functions,
    ignored_imports, // a list of functions that only other programs look at, but not Windows
};
inline constexpr ProgramProblem last_program_problem = ProgramProblem::ignored_imports;

// Every list has a fixed place in the headers. There are more of them, but nobody asks for those.
enum class ProgramList : std::uint8_t {
    exports = 0,
    imports = 1,
    resources = 2, // such as an icon, pictures, texts and the version
    exceptions = 3,
    addresses_to_change = 5, // if the program doesn't get the place in memory that it wants
    debug_info = 6,          // or only a note where it is, for whoever looks for mistakes
    memory_of_threads = 9,
    settings = 10, // above all for protections against attacks
    delayed_imports = 13,
};

// Two numbers with a dot between them, such as 14.36.
struct ProgramVersion {
    std::uint16_t major = 0;
    std::uint16_t minor = 0;

    bool operator==(const ProgramVersion&) const = default;
};

// What is left in the headers from building the program. Every compiler has its own habits, so
// this says something about where the program comes from. But most of it doesn't matter to
// Windows, and anybody can change it.
struct BuildInfo {
    ProgramVersion linker;    // the program that puts everything together at the end
    ProgramVersion windows;   // the oldest one that can start the program
    ProgramVersion subsystem; // the same, but this is the one that Windows really looks at
    ProgramVersion own;       // of the program itself. Hardly anybody fills it in

    // Visual Studio also writes down which tools somebody has used.
    std::uint16_t tool_count = 0;
    std::uint16_t newest_tool = 0; // the highest of their version numbers

    std::uint16_t characteristics = 0; // every bit is the answer to a question
    std::uint16_t protections = 0;     // the same, above all about protections against attacks

    std::uint32_t headers_start = 0; // in the file. Something from the times of DOS comes first
    std::uint32_t headers_size = 0;
    std::uint32_t code_size = 0;
    std::uint32_t data_size = 0;
    std::uint32_t zeros_size = 0; // of the data that starts as zeros, so it isn't in the file
    std::uint64_t stack_size = 0;
    std::uint64_t base = 0; // where it would like to be in memory
    bool has_checksum = false;

    bool operator==(const BuildInfo&) const = default;
};

struct ProgramInfo {
    Processor processor = Processor::other;
    ProgramKind kind = ProgramKind::other;
    bool is_64_bit = false;
    bool is_dotnet = false;
    bool is_python = false; // PyInstaller has packed it, together with everything it needs
    std::uint64_t file_size = 0;

    // In seconds since 1970. Nothing if there is no date. Many programs only have another
    // number in its place, for example those from Windows.
    std::optional<std::uint32_t> date;

    std::uint32_t entry_point = 0; // the address of the first code that runs. 0 if there is none
    std::uint32_t memory_size = 0; // of the whole program, once Windows has loaded it
    std::uint32_t memory_step = 0; // every section starts at a multiple of this

    // The headers also say where some lists are, such as the one with the functions that the
    // program uses. These are their sizes, see ProgramList.
    std::array<std::uint32_t, 16> list_sizes{};
    BuildInfo build;

    std::vector<ProgramSection> sections;
    std::vector<ImportedLibrary> imports;
    std::vector<ExportedFunction> exports;
    std::string own_name; // what a library calls itself. The file can have another name

    FilePart signature; // a digital one. Nobody has checked here whether it's genuine
    FilePart symbols;   // the names of functions, for whoever looks for mistakes in the program

    // What comes after the last section, without the two above. Windows doesn't load it.
    // Installers keep their files there, but it's also a place to hide something.
    FilePart overlay;
    std::optional<double> overlay_entropy;

    std::vector<ProgramProblem> problems; // every one only once

    [[nodiscard]] std::uint32_t size_of(ProgramList list) const
    {
        return list_sizes.at(static_cast<std::size_t>(list));
    }
    [[nodiscard]] bool has(ProgramList list) const { return size_of(list) > 0; }

    bool operator==(const ProgramInfo&) const = default;
};

// In plain words, for the user.
[[nodiscard]] std::string_view to_string(Processor processor) noexcept;
[[nodiscard]] std::string_view to_string(ProgramKind kind) noexcept;
[[nodiscard]] std::string_view to_string(ProgramProblem problem) noexcept;

} // namespace ice
