// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/program_properties.h"

#include "names.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace ice {
namespace {

using Facts = ProgramFacts;
using Section = ProgramSection;

// Less than this doesn't say much about how random something is.
constexpr std::uint64_t enough_code = 2 * 1024;
constexpr std::uint64_t enough_data = 20 * 1024;

// Normal code is at 6 to 6.8. Above this, it's nearly always compressed or encrypted.
constexpr double random_from = 7.0;

// A section can get more memory than it has bytes in the file. A packer needs that for the
// unpacked program. For small ones, it's nothing special.
constexpr std::uint32_t much_memory_for_code = 64 * 1024;
constexpr std::uint32_t much_memory = 100'000;

bool any(const Section& /*section*/)
{
    return true;
}

// Windows starts these when the user opens them.
bool can_start(const ProgramInfo& program)
{
    return program.kind == ProgramKind::window || program.kind == ProgramKind::terminal;
}

double entropy_of(const Section& section)
{
    return section.entropy.value_or(0);
}

double size_of(const Section& section)
{
    return static_cast<double>(section.in_file.size);
}

// How many times larger it is in memory.
double growth_of(const Section& section)
{
    return section.memory_size / std::max(size_of(section), 512.0);
}

double entropy_of(const Section* section)
{
    return section != nullptr ? entropy_of(*section) : 0;
}

double size_of(const Section* section)
{
    return section != nullptr ? size_of(*section) : 0;
}

bool has_enough_code(const Section& section)
{
    return section.can_run && section.in_file.size >= enough_code;
}

bool has_enough_changing_data(const Section& section)
{
    return section.can_write && section.in_file.size >= enough_data;
}

bool is_random(const Section& section)
{
    return entropy_of(section) > random_from;
}

// The largest result for any section that fits, or 0.
template <typename Fits, typename Measure>
double largest(const Facts& facts, Fits fits, Measure measure)
{
    double result = 0;
    for (const Section& section : facts.program().sections) {
        if (fits(section)) {
            result = std::max(result, measure(section));
        }
    }
    return result;
}

template <typename Fits> double count(const Facts& facts, Fits fits)
{
    return static_cast<double>(std::ranges::count_if(facts.program().sections, fits));
}

template <typename Fits> double size_of_all(const Facts& facts, Fits fits)
{
    double result = 0;
    for (const Section& section : facts.program().sections) {
        result += fits(section) ? size_of(section) : 0;
    }
    return result;
}

double size_of(const Facts& facts, ProgramList list)
{
    return facts.program().size_of(list);
}

bool has_same_names(const Facts& facts)
{
    std::set<std::string> names;
    return std::ranges::any_of(facts.program().sections, [&names](const Section& section) {
        return !names.insert(in_small_letters(section.name)).second;
    });
}

// Compilers call the section with the first code by one of these names.
bool starts_in_strange_place(const Facts& facts)
{
    constexpr std::array<std::string_view, 7> normal{".text",  "text", ".code",   "code",
                                                     ".itext", "init", ".textbss"};
    if (facts.start() == nullptr) {
        return false;
    }
    std::string name = in_small_letters(facts.start()->name);
    name.erase(name.find_last_not_of(' ') + 1);
    return std::ranges::find(normal, name) == normal.end();
}

double to_number(const ProgramVersion& version)
{
    return version.major + version.minor / 100.0;
}

double characteristic(const Facts& facts, unsigned int bit)
{
    return (facts.program().build.characteristics & bit) != 0 ? 1 : 0;
}

double protection(const Facts& facts, unsigned int bit)
{
    return (facts.program().build.protections & bit) != 0 ? 1 : 0;
}

// The names are the ones in the file with the model.
constexpr std::array properties{
    // What it is
    NumberProperty{"can_start", Topic::form,
                   [](const Facts& facts) -> double { return can_start(facts.program()); }},
    NumberProperty{
        "is_library", Topic::form,
        [](const Facts& facts) -> double { return facts.program().kind == ProgramKind::library; }},
    NumberProperty{
        "is_driver", Topic::form,
        [](const Facts& facts) -> double { return facts.program().kind == ProgramKind::driver; }},
    NumberProperty{
        "is_for_terminal", Topic::form,
        [](const Facts& facts) -> double { return facts.program().kind == ProgramKind::terminal; }},
    NumberProperty{"is_64_bit", Topic::form,
                   [](const Facts& facts) -> double { return facts.program().is_64_bit; }},

    // How random its parts are
    NumberProperty{"code_entropy", Topic::randomness,
                   [](const Facts& facts) { return entropy_of(facts.code()); }},
    NumberProperty{"start_entropy", Topic::randomness,
                   [](const Facts& facts) { return entropy_of(facts.start()); }},
    NumberProperty{"data_entropy", Topic::randomness,
                   [](const Facts& facts) { return entropy_of(facts.data()); }},
    NumberProperty{"resources_entropy", Topic::randomness,
                   [](const Facts& facts) { return entropy_of(facts.resources()); }},
    NumberProperty{"changing_entropy", Topic::randomness,
                   [](const Facts& facts) {
                       return largest(facts, has_enough_changing_data,
                                      [](const Section& one) { return entropy_of(one); });
                   }},
    NumberProperty{"overlay_entropy", Topic::randomness,
                   [](const Facts& facts) { return facts.program().overlay_entropy.value_or(0); }},
    NumberProperty{
        "random_code_size", Topic::randomness,
        [](const Facts& facts) {
            return largest(
                facts, [](const Section& one) { return has_enough_code(one) && is_random(one); },
                [](const Section& one) { return size_of(one); });
        }},
    NumberProperty{"random_changing_size", Topic::randomness,
                   [](const Facts& facts) {
                       return largest(
                           facts,
                           [](const Section& one) {
                               return has_enough_changing_data(one) && is_random(one);
                           },
                           [](const Section& one) { return size_of(one); });
                   }},

    // Its sections
    NumberProperty{"sections", Topic::form, [](const Facts& facts) { return count(facts, any); }},
    NumberProperty{"code_sections", Topic::form,
                   [](const Facts& facts) {
                       return count(facts, [](const Section& one) { return one.can_run; });
                   }},
    NumberProperty{"changing_sections", Topic::form,
                   [](const Facts& facts) {
                       return count(facts, [](const Section& one) { return one.can_write; });
                   }},
    NumberProperty{"empty_sections", Topic::form,
                   [](const Facts& facts) {
                       return count(facts,
                                    [](const Section& one) { return one.in_file.size == 0; });
                   }},
    NumberProperty{"changing_code_size", Topic::form,
                   [](const Facts& facts) {
                       return largest(
                           facts, [](const Section& one) { return one.can_run && one.can_write; },
                           [](const Section& one) { return size_of(one); });
                   }},
    NumberProperty{"start_address", Topic::form,
                   [](const Facts& facts) -> double { return facts.program().entry_point; }},
    NumberProperty{"starts_in_strange_place", Topic::form,
                   [](const Facts& facts) -> double { return starts_in_strange_place(facts); }},
    NumberProperty{"has_strange_name", Topic::form,
                   [](const Facts& facts) -> double {
                       return std::ranges::any_of(facts.program().sections, is_strange,
                                                  &Section::name);
                   }},
    NumberProperty{"has_same_names", Topic::form,
                   [](const Facts& facts) -> double { return has_same_names(facts); }},
    NumberProperty{"memory_step", Topic::form,
                   [](const Facts& facts) -> double { return facts.program().memory_step; }},

    // Its lists
    NumberProperty{"list_of_exports", Topic::form,
                   [](const Facts& facts) { return size_of(facts, ProgramList::exports); }},
    NumberProperty{"list_of_resources", Topic::form,
                   [](const Facts& facts) { return size_of(facts, ProgramList::resources); }},
    NumberProperty{"list_of_exceptions", Topic::form,
                   [](const Facts& facts) { return size_of(facts, ProgramList::exceptions); }},
    NumberProperty{
        "list_of_addresses", Topic::form,
        [](const Facts& facts) { return size_of(facts, ProgramList::addresses_to_change); }},
    NumberProperty{"list_of_debug_info", Topic::form,
                   [](const Facts& facts) { return size_of(facts, ProgramList::debug_info); }},
    NumberProperty{
        "list_of_thread_memory", Topic::form,
        [](const Facts& facts) { return size_of(facts, ProgramList::memory_of_threads); }},
    NumberProperty{"list_of_settings", Topic::form,
                   [](const Facts& facts) { return size_of(facts, ProgramList::settings); }},

    // How large its parts are
    NumberProperty{
        "file_size", Topic::size,
        [](const Facts& facts) { return static_cast<double>(facts.program().file_size); }},
    NumberProperty{"memory_size", Topic::size,
                   [](const Facts& facts) -> double { return facts.program().memory_size; }},
    NumberProperty{"code_size", Topic::size,
                   [](const Facts& facts) { return size_of(facts.code()); }},
    NumberProperty{"start_size", Topic::size,
                   [](const Facts& facts) { return size_of(facts.start()); }},
    NumberProperty{"data_size", Topic::size,
                   [](const Facts& facts) { return size_of(facts.data()); }},
    NumberProperty{"resources_size", Topic::size,
                   [](const Facts& facts) { return size_of(facts.resources()); }},
    NumberProperty{
        "overlay_size", Topic::size,
        [](const Facts& facts) { return static_cast<double>(facts.program().overlay.size); }},
    NumberProperty{"size_of_sections", Topic::size,
                   [](const Facts& facts) { return size_of_all(facts, any); }},
    NumberProperty{"size_without_code", Topic::size,
                   [](const Facts& facts) {
                       return size_of_all(facts, [](const Section& one) { return !one.can_run; });
                   }},
    NumberProperty{"growth", Topic::size,
                   [](const Facts& facts) {
                       return largest(
                           facts,
                           [](const Section& one) {
                               return (one.can_run || one.can_write) &&
                                      one.memory_size > much_memory;
                           },
                           growth_of);
                   }},
    NumberProperty{"code_growth", Topic::size,
                   [](const Facts& facts) {
                       return largest(
                           facts,
                           [](const Section& one) {
                               return one.can_run && one.memory_size >= much_memory_for_code;
                           },
                           growth_of);
                   }},

    // What it uses
    NumberProperty{
        "functions", Topic::functions,
        [](const Facts& facts) -> double { return static_cast<double>(facts.function_count()); }},
    NumberProperty{
        "functions_by_number", Topic::functions,
        [](const Facts& facts) { return static_cast<double>(facts.functions_by_number()); }},
    NumberProperty{"libraries", Topic::functions,
                   [](const Facts& facts) { return static_cast<double>(facts.library_count()); }},
    NumberProperty{"list_of_imports", Topic::functions,
                   [](const Facts& facts) { return size_of(facts, ProgramList::imports); }},
    NumberProperty{"list_of_delayed_imports", Topic::functions,
                   [](const Facts& facts) { return size_of(facts, ProgramList::delayed_imports); }},

    // How somebody has built it
    NumberProperty{"linker", Topic::build,
                   [](const Facts& facts) { return to_number(facts.program().build.linker); }},
    NumberProperty{"windows", Topic::build,
                   [](const Facts& facts) { return to_number(facts.program().build.windows); }},
    NumberProperty{"subsystem", Topic::build,
                   [](const Facts& facts) { return to_number(facts.program().build.subsystem); }},
    NumberProperty{"own_version", Topic::build,
                   [](const Facts& facts) { return to_number(facts.program().build.own); }},
    NumberProperty{"tools", Topic::build,
                   [](const Facts& facts) -> double { return facts.program().build.tool_count; }},
    NumberProperty{"newest_tool", Topic::build,
                   [](const Facts& facts) -> double { return facts.program().build.newest_tool; }},
    NumberProperty{
        "headers_start", Topic::build,
        [](const Facts& facts) -> double { return facts.program().build.headers_start; }},
    NumberProperty{"headers_size", Topic::build,
                   [](const Facts& facts) -> double { return facts.program().build.headers_size; }},
    NumberProperty{"code_in_headers", Topic::build,
                   [](const Facts& facts) -> double { return facts.program().build.code_size; }},
    NumberProperty{"data_in_headers", Topic::build,
                   [](const Facts& facts) -> double { return facts.program().build.data_size; }},
    NumberProperty{"zeros_in_headers", Topic::build,
                   [](const Facts& facts) -> double { return facts.program().build.zeros_size; }},
    NumberProperty{
        "stack", Topic::build,
        [](const Facts& facts) { return static_cast<double>(facts.program().build.stack_size); }},
    NumberProperty{
        "base", Topic::build,
        [](const Facts& facts) { return static_cast<double>(facts.program().build.base); }},
    NumberProperty{"has_checksum", Topic::build,
                   [](const Facts& facts) -> double { return facts.program().build.has_checksum; }},
    NumberProperty{"cannot_move", Topic::build,
                   [](const Facts& facts) { return characteristic(facts, 0x0001); }},
    NumberProperty{"uses_all_memory", Topic::build,
                   [](const Facts& facts) { return characteristic(facts, 0x0020); }},
    NumberProperty{"has_random_place", Topic::build,
                   [](const Facts& facts) { return protection(facts, 0x0040); }},
    NumberProperty{"cannot_run_data", Topic::build,
                   [](const Facts& facts) { return protection(facts, 0x0100); }},
    NumberProperty{"guards_jumps", Topic::build,
                   [](const Facts& facts) { return protection(facts, 0x4000); }},
    NumberProperty{"knows_terminal_servers", Topic::build,
                   [](const Facts& facts) { return protection(facts, 0x8000); }},
};

} // namespace

ProgramFacts::ProgramFacts(const ProgramInfo& program) : program_(&program)
{
    const ProgramSection* start = nullptr;
    for (const ProgramSection& section : program.sections) {
        if (has_enough_code(section) && entropy_of(section) > entropy_of(code_)) {
            code_ = &section;
        }
        if (!section.can_run && size_of(section) > size_of(data_)) {
            data_ = &section;
        }
        if (in_small_letters(section.name) == ".rsrc") {
            resources_ = &section;
        }
        const std::uint64_t size =
            std::max<std::uint64_t>(section.memory_size, section.in_file.size);
        if (start == nullptr && program.entry_point >= section.address &&
            program.entry_point - section.address < size) {
            start = &section;
        }
    }
    // The descriptions that the model has learned from only have the name of this section. So if
    // there are several with the same name, it's the first one.
    if (program.entry_point != 0 && start != nullptr && !start->name.empty()) {
        start_ = &*std::ranges::find(program.sections, in_small_letters(start->name),
                                     [](const Section& one) { return in_small_letters(one.name); });
    }

    std::set<std::string_view> libraries;
    for (const ImportedLibrary& library : program.imports) {
        if (library.delayed) {
            continue; // the descriptions don't have these
        }
        libraries.insert(library.name);
        libraries_.insert(in_small_letters(library.name));
        function_count_ += library.functions.size();
        for (const ImportedFunction& function : library.functions) {
            if (function.name.empty()) {
                ++functions_by_number_;
            } else {
                functions_.insert(without_last_letter(function.name));
            }
        }
    }
    library_count_ = libraries.size();
}

std::span<const NumberProperty> number_properties() noexcept
{
    return properties;
}

} // namespace ice
