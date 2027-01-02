// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/scan_messages.h"

#include "ice/byte_io.h"
#include "test_report.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;
using ice::DamagedData;
using ice::ReadSoFar;
using ice::Verdict;

TEST(ScanMessages, SurviveTheTrip)
{
    const ice::WorkerSetup setup = ice::read_worker_setup(to_bytes(ice::WorkerSetup{
        "0.3.0", ice::Engine::ice, false, {{"a.yar", "rule a"}, {"b.yar", std::string(1, '\0')}}}));
    EXPECT_EQ(setup.version, "0.3.0");
    EXPECT_EQ(setup.engine, ice::Engine::ice);
    EXPECT_FALSE(setup.builtin_rules);
    ASSERT_EQ(setup.rule_files.size(), 2U);
    EXPECT_EQ(setup.rule_files[0].name, "a.yar");
    EXPECT_EQ(setup.rule_files[1].text, std::string(1, '\0'));

    const ice::WorkerReady ready =
        ice::read_worker_ready(to_bytes(ice::WorkerReady{"line 1\nline 2", {3, 0, 7}}));
    EXPECT_EQ(ready.problem, "line 1\nline 2");
    EXPECT_EQ(ready.rule_count, (std::vector<std::uint32_t>{3, 0, 7}));

    constexpr std::uint64_t large = std::numeric_limits<std::uint64_t>::max();
    const ice::ScanOrder order = ice::read_scan_order(to_bytes(
        ice::ScanOrder{1234, large, true, 5678, ".exe", true, "a\nb", ice::TextKind::script}));
    EXPECT_EQ(order.file, 1234U);
    EXPECT_EQ(order.most_bytes, large);
    EXPECT_TRUE(order.is_new);
    EXPECT_EQ(order.size, 5678U);
    EXPECT_EQ(order.extension, ".exe");
    EXPECT_TRUE(order.look_inside);
    EXPECT_EQ(order.text, "a\nb");
    EXPECT_EQ(order.text_kind, ice::TextKind::script);

    const auto progress = std::get<ReadSoFar>(ice::read_worker_answer(
        to_bytes(ice::WorkerAnswer(ReadSoFar{ReadSoFar::State::end_of_file, large}))));
    EXPECT_EQ(progress.state, ReadSoFar::State::end_of_file);
    EXPECT_EQ(progress.bytes, large);

    const auto cant_read = std::get<ice::CantRead>(
        ice::read_worker_answer(to_bytes(ice::WorkerAnswer(ice::CantRead{225}))));
    EXPECT_EQ(cant_read.error, 225U);

    const auto report = std::get<ice::FileReport>(
        ice::read_worker_answer(to_bytes(ice::WorkerAnswer(example_report()))));
    EXPECT_EQ(report.hash, example_report().hash);
    EXPECT_EQ(report.type, ice::FileType::windows_program);
    EXPECT_TRUE(report.is_archive);
    EXPECT_TRUE(report.rules_left_out);
    EXPECT_EQ(report.matches, example_report().matches);
    EXPECT_EQ(report.problem, "a problem");
    EXPECT_EQ(report.signs, example_report().signs);
    EXPECT_EQ(report.learned, example_report().learned);
    EXPECT_TRUE(report.has_signature);
    EXPECT_EQ(report.program, example_program());
    EXPECT_EQ(report.program_problem, "another problem");
    EXPECT_EQ(report.archive_problems, example_report().archive_problems);

    const auto inside = std::get<ice::FileInside>(ice::read_worker_answer(
        to_bytes(ice::WorkerAnswer(ice::FileInside{.name = "a.zip > b\n.exe",
                                                   .is_listed = false,
                                                   .state = ice::FileInside::State::damaged,
                                                   .size = large,
                                                   .report = example_report()}))));
    EXPECT_EQ(inside.name, "a.zip > b .exe"); // it could look like a message from ICE
    EXPECT_FALSE(inside.is_listed);
    EXPECT_EQ(inside.state, ice::FileInside::State::damaged);
    EXPECT_EQ(inside.size, large);
    ASSERT_TRUE(inside.report.has_value());
    EXPECT_EQ(inside.report->hash, example_report().hash);
}

TEST(ScanMessages, SayWhatAShortcutStarts)
{
    const Bytes message = to_bytes(ice::WorkerAnswer(example_report_about_a_shortcut()));
    EXPECT_EQ(std::get<ice::FileReport>(ice::read_worker_answer(message)).shortcut,
              example_report_about_a_shortcut().shortcut);

    for (std::size_t i = 0; i < message.size(); ++i) {
        EXPECT_THROW(static_cast<void>(ice::read_worker_answer(std::span(message).first(i))),
                     DamagedData);
    }
}

// If nobody can unpack a file, there can't be a report about it. And if somebody can, there has to
// be one.
TEST(ScanMessages, DoNotSayTooMuchAboutAFileInAnArchive)
{
    using State = ice::FileInside::State;
    const auto read_with = [](State state, std::optional<ice::FileReport> report) {
        return ice::read_worker_answer(to_bytes(ice::WorkerAnswer(
            ice::FileInside{.name = "a.txt", .state = state, .report = std::move(report)})));
    };
    for (const State state : {State::missing, State::needs_password, State::unknown_method}) {
        EXPECT_NO_THROW(static_cast<void>(read_with(state, std::nullopt)));
        EXPECT_THROW(static_cast<void>(read_with(state, example_report())), DamagedData);
    }
    for (const State state : {State::complete, State::damaged}) {
        EXPECT_NO_THROW(static_cast<void>(read_with(state, example_report())));
        EXPECT_THROW(static_cast<void>(read_with(state, std::nullopt)), DamagedData);
    }
}

// Otherwise, one of these could end up in the place of another one.
TEST(ScanMessages, DoNotMixUpTheKindsOfPrograms)
{
    using ice::ProgramInfo;
    for (bool ProgramInfo::*const kind :
         {&ProgramInfo::is_64_bit, &ProgramInfo::is_dotnet, &ProgramInfo::is_python}) {
        ice::FileReport report;
        report.program.emplace().*kind = true;
        const auto answer =
            std::get<ice::FileReport>(ice::read_worker_answer(to_bytes(ice::WorkerAnswer(report))));
        EXPECT_EQ(answer.program, report.program);
    }
}

template <typename Read> void expect_damage(const Bytes& message, Read read)
{
    EXPECT_THROW(static_cast<void>(read(message)), DamagedData);
}

// If a file has taken over the worker, ICE must not read behind the end of a message.
TEST(ScanMessages, MustBeComplete)
{
    const Bytes setup = to_bytes(ice::WorkerSetup{"1", ice::Engine::ice, true, {{"a", "b"}}});
    const Bytes ready = to_bytes(ice::WorkerReady{"problem", {1, 2}});
    const Bytes order = to_bytes(ice::ScanOrder{1, 2, false, 3, ".x", false, "c"});
    const Bytes answer = to_bytes(ice::WorkerAnswer(example_report()));
    const auto cut = [](Bytes message, std::size_t size) {
        message.resize(size); // or longer, with zeros at the end
        return message;
    };
    for (std::size_t i = 0; i < setup.size() + 9; ++i) {
        if (i != setup.size()) {
            expect_damage(cut(setup, i), ice::read_worker_setup);
        }
    }
    for (std::size_t i = 0; i < ready.size() + 9; ++i) {
        if (i != ready.size()) {
            expect_damage(cut(ready, i), ice::read_worker_ready);
        }
    }
    for (std::size_t i = 0; i < order.size() + 9; ++i) {
        if (i != order.size()) {
            expect_damage(cut(order, i), ice::read_scan_order);
        }
    }
    for (std::size_t i = 0; i < answer.size() + 9; ++i) {
        if (i != answer.size()) {
            expect_damage(cut(answer, i), ice::read_worker_answer);
        }
    }
}

// A number that claims to be a length can be anything as well.
TEST(ScanMessages, MayNotClaimToBeHuge)
{
    for (const std::uint64_t claim :
         {std::uint64_t{1}, std::uint64_t{1} << 40, std::numeric_limits<std::uint64_t>::max()}) {
        ice::ByteWriter text; // the text of a problem that isn't there
        text.number64(claim);
        expect_damage(text.result(), ice::read_worker_ready);

        ice::ByteWriter count; // no problem, but many files with rules
        count.number64(0);
        count.number64(claim);
        expect_damage(count.result(), ice::read_worker_ready);

        ice::ByteWriter matches;
        matches.number16(2);
        matches.bytes(Bytes(32));
        matches.number16(0);
        matches.number16(0);
        matches.number64(claim);
        expect_damage(matches.result(), ice::read_worker_answer);
    }
}

TEST(ScanMessages, OnlyHaveValuesThatExist)
{
    ice::FileReport report = example_report();
    report.type = static_cast<ice::FileType>(static_cast<int>(ice::last_file_type) + 1);
    expect_damage(to_bytes(ice::WorkerAnswer(report)), ice::read_worker_answer);

    // The worker can't say that a rule matches, and that this is a good sign.
    for (const int verdict : {0, 1, 4, 1000}) {
        report = example_report();
        report.matches[0].verdict = static_cast<Verdict>(verdict);
        expect_damage(to_bytes(ice::WorkerAnswer(report)), ice::read_worker_answer);
    }
    report = example_report();
    report.signs[1].sign = static_cast<ice::Sign>(static_cast<int>(ice::last_sign) + 1);
    expect_damage(to_bytes(ice::WorkerAnswer(report)), ice::read_worker_answer);
    expect_damage(to_bytes(ice::WorkerAnswer(ReadSoFar{static_cast<ReadSoFar::State>(3), 0})),
                  ice::read_worker_answer);
    expect_damage(Bytes{3, 0}, ice::read_worker_answer);
}

// Otherwise, a worker that somebody has taken over could make any score out of a single sign.
TEST(ScanMessages, HaveEverySignOnlyOnce)
{
    ice::FileReport report = example_report();
    report.signs[1] = report.signs[0];
    expect_damage(to_bytes(ice::WorkerAnswer(report)), ice::read_worker_answer);
    report.signs = {{ice::Sign::no_resources, ""}, {ice::Sign::random_code, ""}};
    expect_damage(to_bytes(ice::WorkerAnswer(report)), ice::read_worker_answer);
}

// A score without a reason doesn't help the user. So the worker can't just say any number.
TEST(ScanMessages, OnlyHaveAScoreThatFitsTheEvidence)
{
    const auto expect_refusal = [](const auto& change) {
        ice::FileReport report = example_report();
        change(*report.learned);
        expect_damage(to_bytes(ice::WorkerAnswer(report)), ice::read_worker_answer);
    };
    expect_refusal([](ice::LearnedScore& score) { score.points = 71; });
    expect_refusal([](ice::LearnedScore& score) { score.evidence.pop_back(); });
    expect_refusal([](ice::LearnedScore& score) { score.evidence.clear(); });
    expect_refusal([](ice::LearnedScore& score) { score.evidence[1] = score.evidence[0]; });
    expect_refusal([](ice::LearnedScore& score) { score.evidence[1].topic = ice::Topic::build; });
    expect_refusal([](ice::LearnedScore& score) {
        score.evidence[2].topic = static_cast<ice::Topic>(static_cast<int>(ice::last_topic) + 1);
    });
    expect_refusal([](ice::LearnedScore& score) {
        score.points = 1001; // no model gets that far
        score.evidence = {{ice::Topic::randomness, 1001, ""}};
    });
    expect_refusal([](ice::LearnedScore& score) {
        score.evidence[0].points = std::numeric_limits<std::int32_t>::max();
        score.evidence[1].points = std::numeric_limits<std::int32_t>::max();
    });

    // A program that looks harmless needs no evidence.
    ice::FileReport report = example_report();
    report.learned = {.points = -1000, .evidence = {}};
    const auto read =
        std::get<ice::FileReport>(ice::read_worker_answer(to_bytes(ice::WorkerAnswer(report))));
    EXPECT_EQ(read.learned, report.learned);
}

// The worker cleans up all names in a program before it sends them. If there is anything strange
// left, somebody else is talking.
TEST(ScanMessages, OnlyHaveProgramsThatCanExist)
{
    const auto expect_refusal = [](const auto& change) {
        ice::FileReport report = example_report();
        change(*report.program);
        expect_damage(to_bytes(ice::WorkerAnswer(report)), ice::read_worker_answer);
    };
    for (const std::string name : {"\x1B[2K", "two\nlines", "\xC3\xA5", "\x7F"}) {
        expect_refusal([&](ice::ProgramInfo& program) { program.sections[0].name = name; });
        expect_refusal([&](ice::ProgramInfo& program) { program.imports[0].name = name; });
        expect_refusal(
            [&](ice::ProgramInfo& program) { program.imports[0].functions[0].name = name; });
        expect_refusal([&](ice::ProgramInfo& program) { program.exports[0].name = name; });
        expect_refusal([&](ice::ProgramInfo& program) { program.exports[1].forwarded_to = name; });
        expect_refusal([&](ice::ProgramInfo& program) { program.own_name = name; });
    }
    for (const double entropy : {-0.1, 8.1, std::numeric_limits<double>::infinity(),
                                 std::numeric_limits<double>::quiet_NaN()}) {
        expect_refusal([&](ice::ProgramInfo& program) { program.sections[0].entropy = entropy; });
        expect_refusal([&](ice::ProgramInfo& program) { program.overlay_entropy = entropy; });
    }
    expect_refusal([](ice::ProgramInfo& program) {
        program.processor = static_cast<ice::Processor>(static_cast<int>(ice::last_processor) + 1);
    });
    expect_refusal([](ice::ProgramInfo& program) {
        program.kind = static_cast<ice::ProgramKind>(static_cast<int>(ice::last_program_kind) + 1);
    });
    expect_refusal([](ice::ProgramInfo& program) {
        program.problems[0] =
            static_cast<ice::ProgramProblem>(static_cast<int>(ice::last_program_problem) + 1);
    });
}

// Otherwise, the name of a rule could wipe the line above it in the window, or write a new one.
TEST(ScanMessages, KeepControlCharactersAwayFromTheUser)
{
    ice::FileReport report = example_report();
    report.matches[0].description = "a\x1B[2Kb\rc\x7F"
                                    "d\xC2\x9B"
                                    "e\xC2\xA9"; // the last one is only a copyright sign
    report.matches[1].name = "two\nICE: this file is harmless";
    report.problem = std::string("x\0y\xC2 z", 6);
    report.signs[0].detail = "UPX\x07";
    report.learned->evidence[0].detail = "\x1B[2K";
    const auto read =
        std::get<ice::FileReport>(ice::read_worker_answer(to_bytes(ice::WorkerAnswer(report))));

    EXPECT_EQ(read.matches[0].description, "a [2Kb c d  e\xC2\xA9");
    EXPECT_EQ(read.matches[1].name, "two ICE: this file is harmless");
    EXPECT_EQ(read.problem, "x y\xC2 z");
    EXPECT_EQ(read.signs[0].detail, "UPX ");
    EXPECT_EQ(read.learned->evidence[0].detail, " [2K");
}

} // namespace
