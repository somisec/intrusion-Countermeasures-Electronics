// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/program_news.h"

#include "ice/byte_io.h"
#include "message_parts.h"

namespace ice {
namespace {

// Every message starts with one of these.
enum class Kind : std::uint16_t { started, loaded, lost };

void write(ByteWriter& writer, const ProgramStarted& program)
{
    write_enum(writer, Kind::started);
    writer.number32(program.process);
    writer.number64(program.time);
    write_letters(writer, program.file);
    write_letters(writer, program.command);
    writer.number16(program.is_cut ? 1 : 0);
    writer.number32(program.parent);
    write_letters(writer, program.parent_file);
    write_letters(writer, program.real_parent_file);
}

void write(ByteWriter& writer, const CodeLoaded& code)
{
    write_enum(writer, Kind::loaded);
    writer.number32(code.process);
    write_letters(writer, code.file);
}

void write(ByteWriter& writer, const NewsLost&)
{
    write_enum(writer, Kind::lost);
}

ProgramStarted read_program(ByteReader& reader)
{
    ProgramStarted program;
    program.process = reader.number32();
    program.time = reader.number64();
    program.file = read_letters(reader);
    program.command = read_letters(reader);
    program.is_cut = read_bool(reader);
    program.parent = reader.number32();
    program.parent_file = read_letters(reader);
    program.real_parent_file = read_letters(reader);
    return program;
}

ProgramNews read_news(ByteReader& reader)
{
    switch (read_enum(reader, Kind::lost)) {
    case Kind::started:
        return read_program(reader);
    case Kind::loaded: {
        const std::uint32_t process = reader.number32();
        return CodeLoaded{process, read_letters(reader)};
    }
    case Kind::lost:
        break;
    }
    return NewsLost{};
}

} // namespace

std::vector<std::uint8_t> to_bytes(const ProgramNews& news)
{
    ByteWriter writer;
    std::visit([&writer](const auto& one) { write(writer, one); }, news);
    return writer.result();
}

ProgramNews read_program_news(std::span<const std::uint8_t> message)
{
    ByteReader reader(message);
    ProgramNews news = read_news(reader);
    check_end(reader);
    return news;
}

} // namespace ice
