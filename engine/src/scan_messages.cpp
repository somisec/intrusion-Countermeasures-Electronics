// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/scan_messages.h"

#include "ice/byte_io.h"

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace ice {
namespace {

// Every answer starts with one of these.
enum class AnswerKind : std::uint16_t { read_so_far, cant_read, report };

void write_text(ByteWriter& writer, std::string_view text)
{
    writer.number64(text.size());
    writer.bytes({reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

std::string read_text(ByteReader& reader)
{
    const std::uint64_t size = reader.number64();
    if (size > reader.bytes_left()) {
        throw DamagedData("a text in a message is too long");
    }
    const std::span<const std::uint8_t> bytes = reader.bytes(static_cast<std::size_t>(size));
    return {bytes.begin(), bytes.end()};
}

enum class Lines { one, many };

// The user gets to see these texts. With control characters, a text could move the cursor,
// hide lines or change colours in a terminal, so they become blanks. What a file has a say in
// may only have one line: with a second one, it could look like a message from ICE itself.
std::string read_text_for_user(ByteReader& reader, Lines lines)
{
    std::string text = read_text(reader);
    const auto code_at = [&text](std::size_t i) {
        return i < text.size() ? static_cast<unsigned char>(text[i]) : 0;
    };
    for (std::size_t i = 0; i < text.size(); ++i) {
        const bool new_line = text[i] == '\n' && lines == Lines::many;
        if ((code_at(i) < 0x20 && !new_line) || code_at(i) == 0x7F) {
            text[i] = ' ';
        }
        // In UTF-8, there are more of them from C2 80 to C2 9F.
        if (code_at(i) == 0xC2 && code_at(i + 1) >= 0x80 && code_at(i + 1) < 0xA0) {
            text[i] = ' ';
            text[i + 1] = ' ';
        }
    }
    return text;
}

bool read_bool(ByteReader& reader)
{
    const std::uint16_t value = reader.number16();
    if (value > 1) {
        throw DamagedData("a message has a wrong value for yes or no");
    }
    return value == 1;
}

// Gives a value of the type, up to the last one that exists.
template <typename Enum> Enum read_enum(ByteReader& reader, Enum last)
{
    const std::uint16_t value = reader.number16();
    if (value > static_cast<std::uint16_t>(last)) {
        throw DamagedData("a message has a value that doesn't exist");
    }
    return static_cast<Enum>(value);
}

template <typename Enum> void write_enum(ByteWriter& writer, Enum value)
{
    writer.number16(static_cast<std::uint16_t>(value));
}

void check_end(const ByteReader& reader)
{
    if (reader.bytes_left() != 0) {
        throw DamagedData("there is more in a message than there should be");
    }
}

void write(ByteWriter& writer, const ReadSoFar& progress)
{
    write_enum(writer, AnswerKind::read_so_far);
    write_enum(writer, progress.state);
    writer.number64(progress.bytes);
}

void write(ByteWriter& writer, const CantRead& problem)
{
    write_enum(writer, AnswerKind::cant_read);
    writer.number32(problem.error);
}

void write(ByteWriter& writer, const FileReport& report)
{
    write_enum(writer, AnswerKind::report);
    writer.bytes(report.hash);
    write_enum(writer, report.type);
    writer.number16(report.rules_left_out ? 1 : 0);
    writer.number64(report.matches.size());
    for (const RuleInfo& rule : report.matches) {
        write_text(writer, rule.name);
        write_text(writer, rule.description);
        write_enum(writer, rule.verdict);
    }
    write_text(writer, report.problem);
}

ReadSoFar read_progress(ByteReader& reader)
{
    ReadSoFar progress;
    progress.state = read_enum(reader, ReadSoFar::State::end_of_file);
    progress.bytes = reader.number64();
    return progress;
}

FileReport read_report(ByteReader& reader)
{
    FileReport report;
    std::ranges::copy(reader.bytes(report.hash.size()), report.hash.begin());
    report.type = read_enum(reader, last_file_type);
    report.rules_left_out = read_bool(reader);
    // Nobody knows whether this number is right, so ICE doesn't get memory for all of them at
    // once. If it's too large, the data ends early.
    for (std::uint64_t left = reader.number64(); left > 0; --left) {
        RuleInfo rule;
        rule.name = read_text_for_user(reader, Lines::one);
        rule.description = read_text_for_user(reader, Lines::one);
        rule.verdict = read_enum(reader, Verdict::malicious);
        if (rule.verdict != Verdict::suspicious && rule.verdict != Verdict::malicious) {
            throw DamagedData("a rule can't have found nothing");
        }
        report.matches.push_back(std::move(rule));
    }
    report.problem = read_text_for_user(reader, Lines::one);
    return report;
}

} // namespace

std::vector<std::uint8_t> to_bytes(const WorkerSetup& setup)
{
    ByteWriter writer;
    write_text(writer, setup.version);
    write_enum(writer, setup.engine);
    writer.number16(setup.builtin_rules ? 1 : 0);
    writer.number64(setup.rule_files.size());
    for (const RuleFile& file : setup.rule_files) {
        write_text(writer, file.name);
        write_text(writer, file.text);
    }
    return writer.result();
}

WorkerSetup read_worker_setup(std::span<const std::uint8_t> message)
{
    ByteReader reader(message);
    WorkerSetup setup;
    setup.version = read_text(reader);
    setup.engine = read_enum(reader, Engine::yara_x);
    setup.builtin_rules = read_bool(reader);
    for (std::uint64_t left = reader.number64(); left > 0; --left) {
        RuleFile file;
        file.name = read_text(reader);
        file.text = read_text(reader);
        setup.rule_files.push_back(std::move(file));
    }
    check_end(reader);
    return setup;
}

std::vector<std::uint8_t> to_bytes(const WorkerReady& ready)
{
    ByteWriter writer;
    write_text(writer, ready.problem);
    writer.number64(ready.rule_count.size());
    for (const std::uint32_t count : ready.rule_count) {
        writer.number32(count);
    }
    return writer.result();
}

WorkerReady read_worker_ready(std::span<const std::uint8_t> message)
{
    ByteReader reader(message);
    WorkerReady ready;
    ready.problem = read_text_for_user(reader, Lines::many); // it hasn't seen a file yet
    for (std::uint64_t left = reader.number64(); left > 0; --left) {
        ready.rule_count.push_back(reader.number32());
    }
    check_end(reader);
    return ready;
}

std::vector<std::uint8_t> to_bytes(const ScanOrder& order)
{
    ByteWriter writer;
    writer.number64(order.file);
    writer.number64(order.most_bytes);
    writer.number16(order.is_new ? 1 : 0);
    writer.number64(order.size);
    write_text(writer, order.extension);
    return writer.result();
}

ScanOrder read_scan_order(std::span<const std::uint8_t> message)
{
    ByteReader reader(message);
    ScanOrder order;
    order.file = reader.number64();
    order.most_bytes = reader.number64();
    order.is_new = read_bool(reader);
    order.size = reader.number64();
    order.extension = read_text(reader);
    check_end(reader);
    return order;
}

std::vector<std::uint8_t> to_bytes(const WorkerAnswer& answer)
{
    ByteWriter writer;
    std::visit([&writer](const auto& one) { write(writer, one); }, answer);
    return writer.result();
}

WorkerAnswer read_worker_answer(std::span<const std::uint8_t> message)
{
    ByteReader reader(message);
    WorkerAnswer answer;
    switch (read_enum(reader, AnswerKind::report)) {
    case AnswerKind::read_so_far:
        answer = read_progress(reader);
        break;
    case AnswerKind::cant_read:
        answer = CantRead{reader.number32()};
        break;
    case AnswerKind::report:
        answer = read_report(reader);
        break;
    }
    check_end(reader);
    return answer;
}

} // namespace ice
