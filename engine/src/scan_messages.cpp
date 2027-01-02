// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/scan_messages.h"

#include "ice/byte_io.h"
#include "message_parts.h"

#include <algorithm>
#include <utility>

namespace ice {
namespace {

// Every answer starts with one of these.
enum class AnswerKind : std::uint16_t { read_so_far, cant_read, file_inside, report };

void check_end(const ByteReader& reader)
{
    if (reader.bytes_left() != 0) {
        throw DamagedData("there is more in a message than there should be");
    }
}

// These are the only numbers in the messages that can be below 0.
void write_points(ByteWriter& writer, std::int32_t points)
{
    writer.number32(static_cast<std::uint32_t>(points));
}

std::int32_t read_points(ByteReader& reader)
{
    constexpr std::int32_t most = 1000; // no model gets that far
    const auto points = static_cast<std::int32_t>(reader.number32());
    if (points < -most || points > most) {
        throw DamagedData("a score in a message can't be right");
    }
    return points;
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

void write(ByteWriter& writer, const LearnedScore& score)
{
    write_points(writer, score.points);
    writer.number16(static_cast<std::uint16_t>(score.evidence.size()));
    for (const Evidence& evidence : score.evidence) {
        write_enum(writer, evidence.topic);
        write_points(writer, evidence.points);
        write_text(writer, evidence.detail);
    }
}

void write(ByteWriter& writer, const ShortcutInfo& shortcut)
{
    writer.number16(static_cast<std::uint16_t>(shortcut.targets.size()));
    for (const std::string& target : shortcut.targets) {
        write_text(writer, target);
    }
    write_text(writer, shortcut.relative_target);
    write_text(writer, shortcut.arguments);
    writer.number64(shortcut.extra_bytes);
}

void write_report(ByteWriter& writer, const FileReport& report)
{
    writer.bytes(report.hash);
    write_enum(writer, report.type);
    writer.number16(report.is_archive ? 1 : 0);
    writer.number16(report.rules_left_out ? 1 : 0);
    writer.number64(report.matches.size());
    for (const RuleInfo& rule : report.matches) {
        write_text(writer, rule.name);
        write_text(writer, rule.description);
        write_enum(writer, rule.verdict);
        writer.number16(rule.is_about_scripts ? 1 : 0);
    }
    write_text(writer, report.problem);
    writer.number16(static_cast<std::uint16_t>(report.signs.size()));
    for (const FoundSign& found : report.signs) {
        write_enum(writer, found.sign);
        write_text(writer, found.detail);
    }
    writer.number16(report.learned ? 1 : 0);
    if (report.learned) {
        write(writer, *report.learned);
    }
    writer.number16(report.has_signature ? 1 : 0);
    writer.number16(report.program ? 1 : 0);
    if (report.program) {
        write_program(writer, *report.program);
    }
    write_text(writer, report.program_problem);
    writer.number16(report.shortcut ? 1 : 0);
    if (report.shortcut) {
        write(writer, *report.shortcut);
    }
    writer.number16(static_cast<std::uint16_t>(report.archive_problems.size()));
    for (const ArchiveProblem problem : report.archive_problems) {
        write_enum(writer, problem);
    }
}

void write(ByteWriter& writer, const FileReport& report)
{
    write_enum(writer, AnswerKind::report);
    write_report(writer, report);
}

void write(ByteWriter& writer, const FileInside& file)
{
    write_enum(writer, AnswerKind::file_inside);
    write_text(writer, file.name);
    writer.number16(file.is_listed ? 1 : 0);
    write_enum(writer, file.state);
    writer.number64(file.size);
    writer.number16(file.report ? 1 : 0);
    if (file.report) {
        write_report(writer, *file.report);
    }
}

ReadSoFar read_progress(ByteReader& reader)
{
    ReadSoFar progress;
    progress.state = read_enum(reader, ReadSoFar::State::end_of_file);
    progress.bytes = reader.number64();
    return progress;
}

LearnedScore read_learned_score(ByteReader& reader)
{
    LearnedScore score;
    score.points = read_points(reader);
    std::int32_t sum = 0;
    for (std::uint16_t left = reader.number16(); left > 0; --left) {
        Evidence evidence;
        evidence.topic = read_enum(reader, last_topic);
        evidence.points = read_points(reader);
        evidence.detail = read_text_for_user(reader, Lines::one);
        if (!score.evidence.empty() && score.evidence.back().topic >= evidence.topic) {
            throw DamagedData("the evidence in a message isn't in the right order");
        }
        sum += evidence.points;
        score.evidence.push_back(std::move(evidence));
    }
    if (score.points > 0 ? sum != score.points : !score.evidence.empty()) {
        throw DamagedData("the evidence in a message doesn't fit the score");
    }
    return score;
}

ShortcutInfo read_shortcut_info(ByteReader& reader)
{
    ShortcutInfo shortcut;
    for (std::uint16_t left = reader.number16(); left > 0; --left) {
        shortcut.targets.push_back(read_text_for_user(reader, Lines::one));
    }
    shortcut.relative_target = read_text_for_user(reader, Lines::one);
    shortcut.arguments = read_text_for_user(reader, Lines::one);
    shortcut.extra_bytes = reader.number64();
    return shortcut;
}

FileReport read_report(ByteReader& reader)
{
    FileReport report;
    std::ranges::copy(reader.bytes(report.hash.size()), report.hash.begin());
    report.type = read_enum(reader, last_file_type);
    report.is_archive = read_bool(reader);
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
        rule.is_about_scripts = read_bool(reader);
        report.matches.push_back(std::move(rule));
    }
    report.problem = read_text_for_user(reader, Lines::one);
    for (std::uint16_t left = reader.number16(); left > 0; --left) {
        FoundSign found;
        found.sign = read_enum(reader, last_sign);
        found.detail = read_text_for_user(reader, Lines::one);
        // Every sign only counts once.
        if (!report.signs.empty() && report.signs.back().sign >= found.sign) {
            throw DamagedData("the signs in a message aren't in the right order");
        }
        report.signs.push_back(std::move(found));
    }
    if (read_bool(reader)) {
        report.learned = read_learned_score(reader);
    }
    report.has_signature = read_bool(reader);
    if (read_bool(reader)) {
        report.program = read_program_info(reader);
    }
    report.program_problem = read_text_for_user(reader, Lines::one);
    if (read_bool(reader)) {
        report.shortcut = read_shortcut_info(reader);
    }
    for (std::uint16_t left = reader.number16(); left > 0; --left) {
        const ArchiveProblem problem = read_enum(reader, last_archive_problem);
        if (!report.archive_problems.empty() && report.archive_problems.back() >= problem) {
            throw DamagedData("the problems in a message aren't in the right order");
        }
        report.archive_problems.push_back(problem);
    }
    return report;
}

FileInside read_file_inside(ByteReader& reader)
{
    FileInside file;
    file.name = read_text_for_user(reader, Lines::one);
    file.is_listed = read_bool(reader);
    file.state = read_enum(reader, FileInside::State::unknown_method);
    file.size = reader.number64();
    if (read_bool(reader)) {
        file.report = read_report(reader);
    }
    const bool has_contents =
        file.state == FileInside::State::complete || file.state == FileInside::State::damaged;
    if (file.report.has_value() != has_contents) {
        throw DamagedData("a message knows too much or too little about a file in an archive");
    }
    return file;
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
    writer.number16(order.look_inside ? 1 : 0);
    write_text(writer, order.text);
    write_enum(writer, order.text_kind);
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
    order.look_inside = read_bool(reader);
    order.text = read_text(reader);
    order.text_kind = read_enum(reader, last_text_kind);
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
    case AnswerKind::file_inside:
        answer = read_file_inside(reader);
        break;
    case AnswerKind::report:
        answer = read_report(reader);
        break;
    }
    check_end(reader);
    return answer;
}

} // namespace ice
