// SPDX-License-Identifier: GPL-3.0-or-later
//
// How the worker tells ICE what is inside a program.
#include "message_parts.h"

#include <algorithm>
#include <bit>
#include <optional>
#include <utility>
#include <vector>

namespace ice {
namespace {

// The worker already makes every name printable. If one isn't, somebody has taken it over.
std::string read_name(ByteReader& reader)
{
    std::string name = read_text(reader);
    if (!std::ranges::all_of(name, [](char c) { return c >= 0x20 && c < 0x7F; })) {
        throw DamagedData("there is a name in a message that nobody can print");
    }
    return name;
}

void write_part(ByteWriter& writer, const FilePart& part)
{
    writer.number64(part.start);
    writer.number64(part.size);
}

FilePart read_part(ByteReader& reader)
{
    const std::uint64_t start = reader.number64();
    return {start, reader.number64()};
}

void write_entropy(ByteWriter& writer, const std::optional<double>& entropy)
{
    writer.number16(entropy ? 1 : 0);
    if (entropy) {
        writer.number64(std::bit_cast<std::uint64_t>(*entropy));
    }
}

std::optional<double> read_entropy(ByteReader& reader)
{
    if (!read_bool(reader)) {
        return std::nullopt;
    }
    const auto entropy = std::bit_cast<double>(reader.number64());
    if (!(entropy >= 0 && entropy <= 8)) { // also if it isn't a number at all
        throw DamagedData("there is an entropy in a message that can't exist");
    }
    return entropy;
}

void write_section(ByteWriter& writer, const ProgramSection& section)
{
    write_text(writer, section.name);
    write_part(writer, section.in_file);
    writer.number32(section.address);
    writer.number32(section.memory_size);
    writer.number16(section.can_read ? 1 : 0);
    writer.number16(section.can_write ? 1 : 0);
    writer.number16(section.can_run ? 1 : 0);
    write_entropy(writer, section.entropy);
}

ProgramSection read_section(ByteReader& reader)
{
    ProgramSection section;
    section.name = read_name(reader);
    section.in_file = read_part(reader);
    section.address = reader.number32();
    section.memory_size = reader.number32();
    section.can_read = read_bool(reader);
    section.can_write = read_bool(reader);
    section.can_run = read_bool(reader);
    section.entropy = read_entropy(reader);
    return section;
}

void write_library(ByteWriter& writer, const ImportedLibrary& library)
{
    write_text(writer, library.name);
    writer.number16(library.delayed ? 1 : 0);
    writer.number64(library.functions.size());
    for (const ImportedFunction& function : library.functions) {
        write_text(writer, function.name);
        writer.number16(function.number);
    }
}

// Nobody knows whether the number of entries is right, so none of these get memory for all of
// them at once. If it's too large, the message ends early.
ImportedLibrary read_library(ByteReader& reader)
{
    ImportedLibrary library;
    library.name = read_name(reader);
    library.delayed = read_bool(reader);
    for (std::uint64_t left = reader.number64(); left > 0; --left) {
        ImportedFunction function;
        function.name = read_name(reader);
        function.number = reader.number16();
        library.functions.push_back(std::move(function));
    }
    return library;
}

void write_exports(ByteWriter& writer, const std::vector<ExportedFunction>& functions)
{
    writer.number64(functions.size());
    for (const ExportedFunction& function : functions) {
        write_text(writer, function.name);
        writer.number32(function.number);
        write_text(writer, function.forwarded_to);
    }
}

std::vector<ExportedFunction> read_exports(ByteReader& reader)
{
    std::vector<ExportedFunction> functions;
    for (std::uint64_t left = reader.number64(); left > 0; --left) {
        ExportedFunction function;
        function.name = read_name(reader);
        function.number = reader.number32();
        function.forwarded_to = read_name(reader);
        functions.push_back(std::move(function));
    }
    return functions;
}

} // namespace

void write_program(ByteWriter& writer, const ProgramInfo& program)
{
    write_enum(writer, program.processor);
    write_enum(writer, program.kind);
    writer.number16(program.is_64_bit ? 1 : 0);
    writer.number16(program.is_dotnet ? 1 : 0);
    writer.number16(program.has_resources ? 1 : 0);
    writer.number16(program.has_debug_info ? 1 : 0);
    writer.number16(program.date ? 1 : 0);
    writer.number32(program.date.value_or(0));
    writer.number32(program.entry_point);
    writer.number64(program.sections.size());
    for (const ProgramSection& section : program.sections) {
        write_section(writer, section);
    }
    writer.number64(program.imports.size());
    for (const ImportedLibrary& library : program.imports) {
        write_library(writer, library);
    }
    write_exports(writer, program.exports);
    write_text(writer, program.own_name);
    write_part(writer, program.signature);
    write_part(writer, program.symbols);
    write_part(writer, program.overlay);
    write_entropy(writer, program.overlay_entropy);
    writer.number64(program.problems.size());
    for (const ProgramProblem problem : program.problems) {
        write_enum(writer, problem);
    }
}

ProgramInfo read_program_info(ByteReader& reader)
{
    ProgramInfo program;
    program.processor = read_enum(reader, last_processor);
    program.kind = read_enum(reader, last_program_kind);
    program.is_64_bit = read_bool(reader);
    program.is_dotnet = read_bool(reader);
    program.has_resources = read_bool(reader);
    program.has_debug_info = read_bool(reader);
    const bool has_date = read_bool(reader);
    const std::uint32_t date = reader.number32();
    if (has_date) {
        program.date = date;
    } else if (date != 0) {
        throw DamagedData("there is a date in a message that shouldn't be there");
    }
    program.entry_point = reader.number32();
    for (std::uint64_t left = reader.number64(); left > 0; --left) {
        program.sections.push_back(read_section(reader));
    }
    for (std::uint64_t left = reader.number64(); left > 0; --left) {
        program.imports.push_back(read_library(reader));
    }
    program.exports = read_exports(reader);
    program.own_name = read_name(reader);
    program.signature = read_part(reader);
    program.symbols = read_part(reader);
    program.overlay = read_part(reader);
    program.overlay_entropy = read_entropy(reader);
    for (std::uint64_t left = reader.number64(); left > 0; --left) {
        program.problems.push_back(read_enum(reader, last_program_problem));
    }
    return program;
}

} // namespace ice
