// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/signs.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <string_view>
#include <utility>

// The limits in here come from looking at millions of programs. See docs/score.md.

namespace ice {
namespace {

// Normal code is at 6 to 6.8. Above this, it's nearly always compressed or encrypted.
constexpr double random_code_from = 7.0;

// Pictures are also compressed, and some programs hardly have anything else in them.
constexpr double random_data_from = 7.5;

// Even compressed pictures hardly ever get this far.
constexpr double very_random_from = 7.9;

// Less than this doesn't say much. A small program can have a large picture.
constexpr std::uint64_t enough_code = 2 * 1024;
constexpr std::uint64_t enough_data = 20 * 1024;

// The same goes for a small part of a large program. ffmpeg, for example, has tables that look
// random, and for some reason, Windows may run them and write to them.
bool is_small_part(std::uint64_t size, std::uint64_t size_of_sections)
{
    return size <= size_of_sections / 20;
}

// The compilers for .NET make up to three: the code, the resources, and a list of addresses.
constexpr std::size_t sections_of_dotnet = 3;

// What somebody can do with a function of Windows.
enum Use : unsigned {
    get_memory_elsewhere = 1U << 0U, // in another program
    write_elsewhere = 1U << 1U,
    run_elsewhere = 1U << 2U,
    download_file = 1U << 3U,
    start_program = 1U << 4U,
};

struct KnownFunction {
    std::string_view name;
    Use use;
};

// Windows has two versions of everything with a text in it, such as CreateProcessA and
// CreateProcessW. They are here without the last letter.
constexpr std::array known_functions{
    KnownFunction{"VirtualAllocEx", get_memory_elsewhere},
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
    KnownFunction{"URLDownloadToFile", download_file},
    KnownFunction{"URLDownloadToCacheFile", download_file},
    KnownFunction{"CreateProcess", start_program},
    KnownFunction{"ShellExecute", start_program},
    KnownFunction{"ShellExecuteEx", start_program},
    KnownFunction{"WinExec", start_program},
};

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
            for (const ImportedFunction& function : library.functions) {
                const auto known = std::ranges::find(
                    known_functions, without_last_letter(function.name), &KnownFunction::name);
                if (known != known_functions.end()) {
                    is_used_.at(static_cast<std::size_t>(known - known_functions.begin())) = true;
                }
            }
        }
    }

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

    std::array<bool, known_functions.size()> is_used_{};
};

// The start of a section's name, and the program that puts it there.
struct KnownName {
    std::string_view start;
    std::string_view program;
};

// These make programs smaller. Many harmless ones are packed like this.
constexpr std::array packers{
    KnownName{"UPX", "UPX"},       KnownName{".MPRESS", "MPRESS"}, KnownName{".aspack", "ASPack"},
    KnownName{"ASPack", "ASPack"}, KnownName{"PEC2", "PECompact"}, KnownName{".petite", "Petite"},
    KnownName{"nsp", "NsPack"},    KnownName{".nsp", "NsPack"},
};

// These are there to hide the code, so that nobody can copy a program or find out how it works.
constexpr std::array protectors{
    KnownName{".vmp", "VMProtect"},
    KnownName{".themida", "Themida"},
    KnownName{".winlice", "WinLicense"},
    KnownName{".enigma", "Enigma Protector"},
};

template <std::size_t count>
std::string_view find_name(const ProgramInfo& program, const std::array<KnownName, count>& names)
{
    for (const ProgramSection& section : program.sections) {
        const auto known = std::ranges::find_if(names, [&section](const KnownName& name) {
            return section.name.starts_with(name.start);
        });
        if (known != names.end()) {
            return known->program;
        }
    }
    return {};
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
    if (!start->can_run || is_last) {
        return start->name;
    }
    return std::nullopt;
}

// Whether there is more after the end of the program than in front of it.
bool has_large_overlay(const ProgramInfo& program)
{
    return program.overlay.size > program.overlay.start;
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
            look_for_hidden_code();
            look_at_the_form();
        }
        look_at_problems();
        look_at_functions();
        if (!can_start()) {
            add(Sign::not_startable);
        }
        std::ranges::sort(signs_, {}, &FoundSign::sign);
        return std::move(signs_);
    }

private:
    // Whether Windows starts it when the user opens it. It doesn't for libraries and drivers.
    [[nodiscard]] bool can_start() const
    {
        return program_.kind == ProgramKind::window || program_.kind == ProgramKind::terminal;
    }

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
        // The pictures of these programs are in the same section as the code, so it takes more
        // than in others.
        add_if_any(Sign::random_dotnet, [](const ProgramSection& section) {
            return section.can_run && section.in_file.size >= enough_data &&
                   section.entropy > very_random_from;
        });
        if (program_.overlay.size > 0) {
            add(Sign::dotnet_overlay);
        }
        // A program with parts in C++ gets functions from Windows, and has its sections too.
        if (program_.sections.size() > sections_of_dotnet && program_.imports.size() <= 1) {
            add(Sign::dotnet_sections, std::to_string(program_.sections.size()));
        }
        if (can_start() && !program_.has_debug_info) {
            add(Sign::dotnet_without_debug_info);
        }
    }

    void look_for_hidden_code()
    {
        add_if_any(Sign::random_code, [this](const ProgramSection& section) {
            return section.can_run && section.in_file.size >= enough_code &&
                   !is_small_part(section.in_file.size, size_) &&
                   section.entropy > random_code_from;
        });
        // Many drivers have a part that they only need at the start, and it's like this.
        if (program_.kind != ProgramKind::driver) {
            add_if_any(Sign::changes_its_code, [](const ProgramSection& section) {
                return section.can_run && section.can_write && section.in_file.size > 0;
            });
        }
        add_if_any(Sign::random_data, [this](const ProgramSection& section) {
            return !section.can_run && section.in_file.size >= enough_data &&
                   section.in_file.size > size_ / 3 && section.entropy > random_data_from;
        });
        // The unpacked code is often here for a while. Pictures are in a part that can't change.
        add_if_any(Sign::random_and_changing, [this](const ProgramSection& section) {
            return section.can_write && section.in_file.size >= enough_data &&
                   !is_small_part(section.in_file.size, size_) &&
                   section.entropy > random_code_from;
        });
        if (const std::string_view name = find_name(program_, protectors); !name.empty()) {
            add(Sign::protector, std::string(name));
        }
        if (const std::string_view name = find_name(program_, packers); !name.empty()) {
            add(Sign::packer, std::string(name));
        }
    }

    void look_at_the_form()
    {
        if (program_.entry_point != 0 && program_.kind != ProgramKind::driver) {
            if (const std::optional<std::string> place = strange_start_of(program_)) {
                add(Sign::strange_start, *place);
            }
        }
        add_if_any(Sign::strange_name,
                   [](const ProgramSection& section) { return is_strange(section.name); });
        add_if_any(Sign::same_name, [this](const ProgramSection& section) {
            return std::ranges::count(program_.sections, section.name, &ProgramSection::name) > 1;
        });
        if (can_start() && !program_.has_resources) {
            add(Sign::no_resources);
        }
        // Installers have their files there, but those are compressed.
        if (has_large_overlay(program_) && program_.overlay_entropy &&
            *program_.overlay_entropy <= random_data_from) {
            add(Sign::large_overlay);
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

    void look_at_functions()
    {
        if (functions_.can(get_memory_elsewhere) ||
            (functions_.can(write_elsewhere) && functions_.can(run_elsewhere))) {
            add(Sign::gets_into_programs,
                functions_.names(get_memory_elsewhere | write_elsewhere | run_elsewhere));
        }
        if (functions_.can(download_file) && functions_.can(start_program)) {
            add(Sign::downloads_and_starts, functions_.names(download_file | start_program));
        }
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
    if (is_small_part(size, size_of_sections)) {
        return false;
    }
    return (section.can_run && size >= enough_code) ||
           (size >= enough_data && (section.can_write || size > size_of_sections / 3));
}

bool needs_entropy_of_overlay(const ProgramInfo& program)
{
    return !program.is_dotnet && has_large_overlay(program);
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
