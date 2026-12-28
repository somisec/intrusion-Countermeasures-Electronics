// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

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

struct ProgramInfo {
    Processor processor = Processor::other;
    ProgramKind kind = ProgramKind::other;
    bool is_64_bit = false;
    bool is_dotnet = false;
    bool has_resources = false;  // such as an icon, pictures, texts and the version
    bool has_debug_info = false; // or only a note where it is, for whoever looks for mistakes

    // In seconds since 1970. Nothing if there is no date. Many programs only have another
    // number in its place, for example those from Windows.
    std::optional<std::uint32_t> date;

    std::uint32_t entry_point = 0; // the address of the first code that runs. 0 if there is none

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

    bool operator==(const ProgramInfo&) const = default;
};

// In plain words, for the user.
[[nodiscard]] std::string_view to_string(Processor processor) noexcept;
[[nodiscard]] std::string_view to_string(ProgramKind kind) noexcept;
[[nodiscard]] std::string_view to_string(ProgramProblem problem) noexcept;

} // namespace ice
