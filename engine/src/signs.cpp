// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/signs.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <string_view>
#include <utility>

// The limits in here come from looking at more than 70,000 harmless programs. See docs/score.md.

namespace ice {
namespace {

// Normal code is at 6 to 6.8. Above this, it's nearly always compressed or encrypted.
constexpr double random_code_from = 7.2;

// Pictures are also compressed, and some programs hardly have anything else in them.
constexpr double random_data_from = 7.5;

// Less than this doesn't say much. A small program can have a large picture.
constexpr std::uint64_t enough_code = 2 * 1024;
constexpr std::uint64_t enough_data = 20 * 1024;

// A normal program of this size uses far more than so many functions.
constexpr std::uint64_t enough_for_functions = 20 * 1024;
constexpr std::size_t few_functions = 15;

// What somebody can do with a function of Windows.
enum Use : unsigned {
    write_elsewhere = 1U << 0U, // into the memory of another program
    run_elsewhere = 1U << 1U,   // code in there
    load_library = 1U << 2U,
    find_function = 1U << 3U,
    download_file = 1U << 4U,
    start_program = 1U << 5U,
    see_keys = 1U << 6U,
    see_screen = 1U << 7U,
    see_clipboard = 1U << 8U,
    read_passwords = 1U << 9U,
};

struct KnownFunction {
    std::string_view name;
    Use use;
};

// Windows has two versions of everything with a text in it, such as LoadLibraryA and
// LoadLibraryW. They are here without the last letter.
constexpr std::array known_functions{
    KnownFunction{"WriteProcessMemory", write_elsewhere},
    KnownFunction{"NtWriteVirtualMemory", write_elsewhere},
    KnownFunction{"ZwWriteVirtualMemory", write_elsewhere},
    KnownFunction{"NtMapViewOfSection", write_elsewhere},
    KnownFunction{"ZwMapViewOfSection", write_elsewhere},
    KnownFunction{"CreateRemoteThread", run_elsewhere},
    KnownFunction{"CreateRemoteThreadEx", run_elsewhere},
    KnownFunction{"NtCreateThreadEx", run_elsewhere},
    KnownFunction{"ZwCreateThreadEx", run_elsewhere},
    KnownFunction{"RtlCreateUserThread", run_elsewhere},
    KnownFunction{"QueueUserAPC", run_elsewhere},
    KnownFunction{"NtQueueApcThread", run_elsewhere},
    KnownFunction{"SetThreadContext", run_elsewhere},
    KnownFunction{"Wow64SetThreadContext", run_elsewhere},
    KnownFunction{"LoadLibrary", load_library},
    KnownFunction{"LoadLibraryEx", load_library},
    KnownFunction{"GetModuleHandle", load_library},
    KnownFunction{"LdrLoadDll", load_library},
    KnownFunction{"GetProcAddress", find_function},
    KnownFunction{"LdrGetProcedureAddress", find_function},
    KnownFunction{"URLDownloadToFile", download_file},
    KnownFunction{"URLDownloadToCacheFile", download_file},
    KnownFunction{"CreateProcess", start_program},
    KnownFunction{"ShellExecute", start_program},
    KnownFunction{"ShellExecuteEx", start_program},
    KnownFunction{"WinExec", start_program},
    KnownFunction{"GetAsyncKeyState", see_keys},
    KnownFunction{"BitBlt", see_screen},
    KnownFunction{"GetClipboardData", see_clipboard},
    KnownFunction{"CredEnumerate", read_passwords},
    KnownFunction{"VaultEnumerateItems", read_passwords},
    KnownFunction{"LsaRetrievePrivateData", read_passwords},
    KnownFunction{"LsaEnumerateLogonSessions", read_passwords},
    KnownFunction{"SamConnect", read_passwords},
};

constexpr char to_small_letter(char letter)
{
    return letter >= 'A' && letter <= 'Z' ? static_cast<char>(letter - 'A' + 'a') : letter;
}

std::string_view without_last_letter(std::string_view name)
{
    const bool has_two_versions = name.size() > 2 && (name.back() == 'A' || name.back() == 'W') &&
                                  name[name.size() - 2] >= 'a' && name[name.size() - 2] <= 'z';
    return has_two_versions ? name.substr(0, name.size() - 1) : name;
}

// The functions of Windows that a program uses, as far as it tells.
class Functions {
public:
    explicit Functions(const ProgramInfo& program)
    {
        for (const ImportedLibrary& library : program.imports) {
            count_ += library.functions.size();
            for (const ImportedFunction& function : library.functions) {
                const auto known = std::ranges::find(
                    known_functions, without_last_letter(function.name), &KnownFunction::name);
                if (known != known_functions.end()) {
                    is_used_.at(static_cast<std::size_t>(known - known_functions.begin())) = true;
                }
            }
        }
    }

    [[nodiscard]] std::size_t count() const noexcept { return count_; }

    [[nodiscard]] bool can(Use use) const
    {
        return std::ranges::any_of(known_functions, [this, use](const KnownFunction& function) {
            return function.use == use && uses(function);
        });
    }

    // The names of the functions with any of these uses.
    [[nodiscard]] std::string names(unsigned uses_of_them) const
    {
        std::string names;
        for (const KnownFunction& function : known_functions) {
            if ((function.use & uses_of_them) != 0 && uses(function)) {
                names += names.empty() ? "" : ", ";
                names += function.name;
            }
        }
        return names;
    }

private:
    [[nodiscard]] bool uses(const KnownFunction& function) const
    {
        return is_used_[static_cast<std::size_t>(&function - known_functions.data())];
    }

    std::size_t count_ = 0;
    std::array<bool, known_functions.size()> is_used_{};
};

// The start of a section's name, and the packer that uses it.
constexpr std::array<std::pair<std::string_view, std::string_view>, 14> packers{{
    {"UPX", "UPX"},
    {".MPRESS", "MPRESS"},
    {".aspack", "ASPack"},
    {"ASPack", "ASPack"},
    {"PEC2", "PECompact"},
    {".petite", "Petite"},
    {"nsp", "NsPack"},
    {".nsp", "NsPack"},
    {".vmp", "VMProtect"},
    {".themida", "Themida"},
    {".winlice", "WinLicense"},
    {".enigma", "Enigma Protector"},
    {".RLPack", "RLPack"},
    {".y0da", "Yoda's Protector"},
}};

// Visual Studio puts an empty one into programs that somebody still works on. Such a program
// can take in new code while it runs.
bool is_for_debugging(const ProgramSection& section)
{
    return section.name == ".textbss" && section.in_file.size == 0;
}

// Such as "\x00\x90". The parser writes everything like this that isn't a normal character.
bool is_strange(std::string_view name)
{
    return name.find("\\x") != std::string_view::npos ||
           name.find_first_not_of(' ') == std::string_view::npos;
}

// Where the first code of the program is, if that's not where a compiler puts it.
std::optional<std::string> strange_start_of(const ProgramInfo& program)
{
    const auto start = std::ranges::find_if(program.sections, [&](const ProgramSection& section) {
        const std::uint64_t size =
            std::max<std::uint64_t>(section.memory_size, section.in_file.size);
        return program.entry_point >= section.address &&
               program.entry_point - section.address < size;
    });
    if (start == program.sections.end()) {
        return "outside of every section";
    }
    const bool is_last = program.sections.size() > 2 && start == program.sections.end() - 1;
    if (!start->can_run || start->can_write || is_last) {
        return start->name;
    }
    return std::nullopt;
}

// Collects the signs.
class Finder {
public:
    explicit Finder(const ProgramInfo& program)
        : program_(program), functions_(program), size_(size_of_sections(program))
    {
    }

    [[nodiscard]] std::vector<FoundSign> find()
    {
        if (program_.is_dotnet) {
            look_at_dotnet();
        } else {
            look_at_sections();
            look_at_functions();
        }
        look_at_problems();
        look_at_uses();
        std::ranges::stable_sort(signs_, {}, &FoundSign::sign);
        return std::move(signs_);
    }

private:
    void add(Sign sign, std::string detail = {}) { signs_.push_back({sign, std::move(detail)}); }

    // Adds a sign if there is such a section, and says which one it is.
    template <typename Test> void add_if_any(Sign sign, Test test)
    {
        const auto section = std::ranges::find_if(program_.sections, test);
        if (section != program_.sections.end()) {
            add(sign, section->name);
        }
    }

    void look_at_dotnet()
    {
        add_if_any(Sign::random_dotnet, [](const ProgramSection& section) {
            return section.can_run && section.in_file.size >= enough_data &&
                   section.entropy > random_data_from;
        });
    }

    void look_at_sections()
    {
        add_if_any(Sign::random_code, [this](const ProgramSection& section) {
            return section.can_run && needs_entropy(section, size_) &&
                   section.entropy > random_code_from;
        });
        add_if_any(Sign::random_data, [this](const ProgramSection& section) {
            return !section.can_run && needs_entropy(section, size_) &&
                   section.entropy > random_data_from;
        });
        // Many drivers have a part that they only need at the start, and it's like this.
        if (program_.kind != ProgramKind::driver) {
            add_if_any(Sign::changes_its_code, [](const ProgramSection& section) {
                return section.can_run && section.can_write && section.in_file.size > 0;
            });
        }
        add_if_any(Sign::code_only_in_memory, [](const ProgramSection& section) {
            return section.can_run && section.in_file.size == 0 && section.memory_size >= 4096 &&
                   !is_for_debugging(section);
        });
        for (const ProgramSection& section : program_.sections) {
            const auto packer = std::ranges::find_if(packers, [&section](const auto& known) {
                return section.name.starts_with(known.first);
            });
            if (packer != packers.end()) {
                add(Sign::packer, std::string(packer->second));
                break;
            }
        }
        if (program_.entry_point != 0 && program_.kind != ProgramKind::driver) {
            if (const std::optional<std::string> place = strange_start_of(program_)) {
                add(Sign::strange_start, *place);
            }
        }
        add_if_any(Sign::strange_name,
                   [](const ProgramSection& section) { return is_strange(section.name); });
    }

    // A program has to ask Windows for nearly everything that it does. If it hardly asks for
    // anything, it finds the rest while it runs, and nobody can see that in the file.
    void look_at_functions()
    {
        const bool is_library = program_.kind == ProgramKind::library;
        const bool is_program =
            program_.kind == ProgramKind::window || program_.kind == ProgramKind::terminal;
        if (program_.entry_point == 0 || size_ < enough_for_functions ||
            !(is_library || is_program)) {
            return;
        }
        if (functions_.count() == 0) {
            add(Sign::no_functions);
            return;
        }
        if (is_program && functions_.count() <= few_functions) {
            add(Sign::few_functions, std::to_string(functions_.count()));
        }
        if (functions_.count() <= few_functions + 5 && functions_.can(load_library) &&
            functions_.can(find_function)) {
            add(Sign::looks_up_functions, functions_.names(load_library | find_function));
        }
    }

    void look_at_problems()
    {
        const auto has = [this](ProgramProblem problem) {
            return std::ranges::find(program_.problems, problem) != program_.problems.end();
        };
        if (has(ProgramProblem::ignored_imports)) {
            add(Sign::ignored_imports);
        }
        if (has(ProgramProblem::imports_damaged)) {
            add(Sign::damaged_imports);
        }
    }

    void look_at_uses()
    {
        if (functions_.can(write_elsewhere) && functions_.can(run_elsewhere)) {
            add(Sign::gets_into_programs, functions_.names(write_elsewhere | run_elsewhere));
        }
        if (functions_.can(download_file) && functions_.can(start_program)) {
            add(Sign::downloads_and_starts, functions_.names(download_file | start_program));
        }
        if (functions_.can(see_keys) &&
            (functions_.can(see_screen) || functions_.can(see_clipboard)) && uses_network()) {
            add(Sign::spies, functions_.names(see_keys | see_screen | see_clipboard));
        }
        if (functions_.can(read_passwords)) {
            add(Sign::reads_passwords, functions_.names(read_passwords));
        }
    }

    // Many programs only ask for the numbers of these functions, so the library has to do.
    [[nodiscard]] bool uses_network() const
    {
        constexpr std::array<std::string_view, 4> libraries{"ws2_32.dll", "wsock32.dll",
                                                            "wininet.dll", "winhttp.dll"};
        return std::ranges::any_of(program_.imports, [&](const ImportedLibrary& library) {
            return std::ranges::any_of(libraries, [&library](std::string_view name) {
                return std::ranges::equal(library.name, name, {}, to_small_letter);
            });
        });
    }

    const ProgramInfo& program_;
    Functions functions_;
    const std::uint64_t size_; // of all sections in the file
    std::vector<FoundSign> signs_;
};

} // namespace

bool needs_entropy(const ProgramSection& section, std::uint64_t size_of_sections)
{
    const std::uint64_t size = section.in_file.size;
    return section.can_run ? size >= enough_code
                           : size >= enough_data && size > size_of_sections / 3;
}

std::uint64_t size_of_sections(const ProgramInfo& program)
{
    std::uint64_t size = 0;
    for (const ProgramSection& section : program.sections) {
        size += section.in_file.size;
    }
    return size;
}

std::vector<FoundSign> find_signs(const ProgramInfo& program)
{
    return Finder(program).find();
}

} // namespace ice
