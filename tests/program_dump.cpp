// SPDX-License-Identifier: GPL-3.0-or-later
//
// Writes down what ICE's parser finds in programs, for tests/compare-with-pefile.py. It gets
// the paths line by line, and gives a line of JSON for each. No program of ICE uses it.
//
// The score is there as well, as if nobody had signed the program. That helps to find out how
// often a sign shows up in harmless programs.
#include "ice/byte_io.h"
#include "ice/contents.h"
#include "ice/learned_model.h"
#include "ice/program_properties.h"
#include "ice/program_reader.h"
#include "ice/score.h"
#include "ice/signs.h"

#include <cstdint>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::vector<std::uint8_t> read_file(const std::string& name)
{
    const std::filesystem::path path(std::u8string(name.begin(), name.end()));
    std::ifstream file(path, std::ios::binary);
    file.exceptions(std::ios::badbit | std::ios::failbit);
    std::vector<std::uint8_t> bytes(std::filesystem::file_size(path));
    file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return bytes;
}

std::string in_quotes(std::string_view text)
{
    std::string result = "\"";
    for (const char c : text) {
        if (c == '"' || c == '\\') {
            result += '\\';
        }
        result += c;
    }
    return result + '"';
}

template <typename List, typename Write> std::string list_of(const List& list, Write write)
{
    std::string result = "[";
    for (const auto& one : list) {
        result += (result.size() > 1 ? "," : "") + write(one);
    }
    return result + ']';
}

std::string number_or_null(std::optional<double> number)
{
    return number ? std::format("{:.12f}", *number) : "null";
}

std::string to_json(const ice::ProgramSection& section)
{
    return std::format(R"([{},{},{},{},{},{},{},{},{}])", in_quotes(section.name), section.address,
                       section.memory_size, section.in_file.start, section.in_file.size,
                       section.can_read, section.can_write, section.can_run,
                       number_or_null(section.entropy));
}

std::string to_json(const ice::ImportedLibrary& library)
{
    return std::format("[{},{},{}]", in_quotes(library.name), library.delayed,
                       list_of(library.functions, [](const ice::ImportedFunction& function) {
                           return function.name.empty() ? std::to_string(function.number)
                                                        : in_quotes(function.name);
                       }));
}

std::string to_json(const ice::ExportedFunction& function)
{
    return std::format("[{},{},{}]", in_quotes(function.name), function.number,
                       in_quotes(function.forwarded_to));
}

std::string to_json(const ice::Score& score)
{
    return std::format(R"("points":{},"reasons":{})", score.points,
                       list_of(score.parts, [](const ice::Score::Part& part) {
                           return in_quotes(std::format("{:+} {}", part.points, part.text));
                       }));
}

std::string to_json(const ice::ProgramFacts& facts)
{
    const auto number = [&facts](const ice::NumberProperty& property) {
        return std::format("{}:{}", in_quotes(property.name), property.value(facts));
    };
    std::string numbers = list_of(ice::number_properties(), number);
    numbers.front() = '{';
    numbers.back() = '}';
    const auto name = [](std::string_view one) { return in_quotes(one); };
    return std::format(R"("numbers":{},"functions":{},"libraries":{})", numbers,
                       list_of(facts.functions(), name), list_of(facts.libraries(), name));
}

std::string to_json(const ice::ProgramInfo& info)
{
    const auto section = [](const ice::ProgramSection& one) { return to_json(one); };
    const auto library = [](const ice::ImportedLibrary& one) { return to_json(one); };
    const auto function = [](const ice::ExportedFunction& one) { return to_json(one); };
    const auto problem = [](ice::ProgramProblem one) { return in_quotes(to_string(one)); };
    return std::format(
        R"("processor":{},"kind":{},"is_64_bit":{},"is_dotnet":{},"is_python":{},"date":{},"entry_point":{},)"
        R"("memory_size":{},"memory_step":{},"list_sizes":{},)"
        R"("sections":{},"imports":{},"exports":{},"own_name":{},"signature":[{},{}],)"
        R"("symbols":[{},{}],"overlay":[{},{},{}],"problems":{})",
        in_quotes(to_string(info.processor)), in_quotes(to_string(info.kind)), info.is_64_bit,
        info.is_dotnet, info.is_python, info.date ? std::to_string(*info.date) : "null",
        info.entry_point, info.memory_size, info.memory_step,
        list_of(info.list_sizes, [](std::uint32_t size) { return std::to_string(size); }),
        list_of(info.sections, section), list_of(info.imports, library),
        list_of(info.exports, function), in_quotes(info.own_name), info.signature.start,
        info.signature.size, info.symbols.start, info.symbols.size, info.overlay.start,
        info.overlay.size, number_or_null(info.overlay_entropy), list_of(info.problems, problem));
}

} // namespace

int main()
{
    // pefile measures every byte, so this has to do the same.
    ice::ProgramLimits limits;
    limits.text = 64 * 1024 * 1024;
    limits.reads = std::numeric_limits<std::size_t>::max();
    limits.measured_per_section = std::numeric_limits<std::uint64_t>::max();
    limits.measured = std::numeric_limits<std::uint64_t>::max();

    std::string path;
    while (std::getline(std::cin, path)) {
        std::string result;
        try {
            const std::vector<std::uint8_t> bytes = read_file(path);
            ice::MemoryContents contents(bytes);
            const ice::ProgramInfo program = read_program(contents, limits);
            std::optional<ice::LearnedScore> learned;
            if (!program.is_dotnet) {
                learned = ask_model(program);
            }
            result =
                to_json(program) + ',' + to_json(ice::ProgramFacts(program)) + ',' +
                to_json(score_of(find_signs(program), learned, {})) +
                std::format(R"(,"learned":{})", learned ? std::to_string(learned->points) : "null");
        } catch (const ice::DamagedData& error) {
            result = "\"damaged\":" + in_quotes(error.what());
        } catch (const std::exception& error) {
            result = "\"error\":" + in_quotes(error.what());
        }
        std::cout << "{\"file\":" << in_quotes(path) << ',' << result << "}\n" << std::flush;
    }
}
