// SPDX-License-Identifier: GPL-3.0-or-later
#include "program_text.h"

#include "wording.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string_view>
#include <vector>

namespace {

std::string date_text(std::uint32_t seconds_since_1970)
{
    const std::chrono::sys_seconds time{std::chrono::seconds(seconds_since_1970)};
    const std::chrono::year_month_day day(std::chrono::floor<std::chrono::days>(time));
    return std::format("{:04}-{:02}-{:02}", static_cast<int>(day.year()),
                       static_cast<unsigned>(day.month()), static_cast<unsigned>(day.day()));
}

std::string entropy_text(const std::optional<double>& entropy)
{
    return entropy ? std::format("{:.2f}", *entropy) : "-";
}

std::string rights_text(const ice::ProgramSection& section)
{
    std::string text;
    const auto add = [&text](bool can, std::string_view word) {
        if (can) {
            text += text.empty() ? "" : ", ";
            text += word;
        }
    };
    add(section.can_read, "read");
    add(section.can_write, "write");
    add(section.can_run, "run");
    return text.empty() ? "none" : text;
}

// The name of the section with the first code that runs.
std::string place_of_entry_point(const ice::ProgramInfo& program)
{
    for (const ice::ProgramSection& section : program.sections) {
        const std::uint64_t size =
            std::max<std::uint64_t>(section.memory_size, section.in_file.size);
        if (program.entry_point >= section.address &&
            program.entry_point - section.address < size) {
            return std::format("in {}",
                               section.name.empty() ? "a section without a name" : section.name);
        }
    }
    return "outside of every section";
}

std::string basics(const ice::ProgramInfo& program)
{
    std::string text =
        std::format("Inside, it's a {}{}, for {} processors ({}-bit).",
                    ice::to_string(program.kind), program.is_dotnet ? " for .NET" : "",
                    ice::to_string(program.processor), program.is_64_bit ? 64 : 32);
    if (program.is_python) {
        text += "\n    It only starts a program in Python. PyInstaller has packed that one, so ICE "
                "can't look into it.";
    }
    if (!program.own_name.empty()) {
        text += std::format("\n    It calls itself {}.", program.own_name);
    }
    if (program.date) {
        text += std::format("\n    It says that it's from {}. Anybody can write any date in there.",
                            date_text(*program.date));
    }
    if (program.entry_point != 0) {
        text += std::format("\n    It starts at address {:#x}, {}.", program.entry_point,
                            place_of_entry_point(program));
    }
    return text;
}

std::string sections(const ice::ProgramInfo& program)
{
    if (program.sections.empty()) {
        return "It has no sections.";
    }
    std::size_t width = 10;
    for (const ice::ProgramSection& section : program.sections) {
        width = std::max(width, section.name.size());
    }
    std::string text = std::format("    {:<{}}  {:>11}  {:>11}  {:>7}  {}", "Section", width,
                                   "In the file", "In memory", "Entropy", "Windows can");
    for (const ice::ProgramSection& section : program.sections) {
        text += std::format("\n    {:<{}}  {:>11}  {:>11}  {:>7}  {}", section.name, width,
                            size_text(section.in_file.size), size_text(section.memory_size),
                            entropy_text(section.entropy), rights_text(section));
    }
    return text + "\n\n    The entropy says how random the bytes are, from 0 to 8. Code is at "
                  "about 6.\n    Compressed or encrypted data is close to 8.";
}

std::string imports(const ice::ProgramInfo& program, bool show_functions)
{
    if (program.imports.empty()) {
        return "It doesn't say which functions of Windows it uses.";
    }
    std::size_t functions = 0;
    std::size_t width = 0;
    for (const ice::ImportedLibrary& library : program.imports) {
        functions += library.functions.size();
        width = std::max(width, std::min<std::size_t>(library.name.size(), 50));
    }
    std::string text = std::format("It uses {} from {}:", count(functions, "function", "functions"),
                                   count(program.imports.size(), "library", "libraries"));
    for (const ice::ImportedLibrary& library : program.imports) {
        text += std::format("\n    {:<{}}  {:>6}{}", library.name, width,
                            with_commas(library.functions.size()),
                            library.delayed ? ", but Windows only loads it if it's needed" : "");
        for (const ice::ImportedFunction& function : library.functions) {
            if (show_functions) {
                text += "\n        ";
                text += function.name.empty() ? std::format("number {}", function.number)
                                              : function.name;
            }
        }
    }
    return text;
}

std::string exports(const ice::ProgramInfo& program, bool show_functions)
{
    std::string text = std::format("It offers {} to other programs{}",
                                   count(program.exports.size(), "function", "functions"),
                                   show_functions ? ":" : ".");
    for (const ice::ExportedFunction& function : program.exports) {
        if (show_functions) {
            text += "\n    ";
            text +=
                function.name.empty() ? std::format("number {}", function.number) : function.name;
            if (!function.forwarded_to.empty()) {
                text += std::format(", which is really {}", function.forwarded_to);
            }
        }
    }
    return text;
}

} // namespace

std::string describe_signature(const ice::SignatureInfo& signature)
{
    using State = ice::SignatureInfo::State;
    const std::string signer =
        signature.signer.empty() ? "somebody without a name" : signature.signer;
    switch (signature.state) {
    case State::none:
        return "none. So nobody can tell who has made the file, and whether somebody has changed "
               "it";
    case State::genuine:
        return std::format("genuine. It's signed by {}{}, and nobody has changed it since", signer,
                           signature.is_windows ? " as a part of Windows" : "");
    case State::changed:
        return std::format("wrong. Somebody has changed the file since {} signed it, or the "
                           "signature comes from another file",
                           signer);
    case State::unchecked:
        return "there is one, but ICE can only check it after somebody has unpacked the file";
    case State::not_trusted:
        break;
    }
    return std::format("doubtful. It says that it's from {}, but Windows doesn't trust it. Anybody "
                       "can make a signature like that",
                       signer);
}

std::string describe_program(const ice::ProgramInfo& program, bool show_functions)
{
    std::vector<std::string> paragraphs{basics(program), sections(program),
                                        imports(program, show_functions)};
    if (!program.exports.empty()) {
        paragraphs.push_back(exports(program, show_functions));
    }
    if (program.overlay.size > 0) {
        paragraphs.push_back(std::format(
            "After its last section, there are {} more, with an entropy of {}. Windows doesn't "
            "load them.\nInstallers keep their files there, but it's also a place to hide "
            "something.",
            size_text(program.overlay.size), entropy_text(program.overlay_entropy)));
    }
    if (program.symbols.size > 0) {
        paragraphs.push_back(std::format("It still has the names of its own functions in it ({}). "
                                         "They help to find mistakes.",
                                         size_text(program.symbols.size)));
    }
    if (!program.problems.empty()) {
        std::string problems = "Something is wrong with this program:";
        for (const ice::ProgramProblem problem : program.problems) {
            problems += std::format("\n    {}.", ice::to_string(problem));
        }
        paragraphs.push_back(problems);
    }
    std::string text;
    for (const std::string& paragraph : paragraphs) {
        text += text.empty() ? "" : "\n\n";
        text += paragraph;
    }
    return text;
}
