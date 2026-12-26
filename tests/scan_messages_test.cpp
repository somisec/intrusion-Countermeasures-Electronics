// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/scan_messages.h"

#include "ice/byte_io.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;
using ice::DamagedData;
using ice::ReadSoFar;
using ice::Verdict;

ice::FileReport example_report()
{
    ice::FileReport report;
    report.hash.fill(0xAB);
    report.type = ice::FileType::windows_program;
    report.rules_left_out = true;
    report.matches = {{.name = "one", .description = "ett", .verdict = Verdict::suspicious},
                      {.name = "two", .description = "två ord", .verdict = Verdict::malicious}};
    report.problem = "a problem";
    return report;
}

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
    const ice::ScanOrder order =
        ice::read_scan_order(to_bytes(ice::ScanOrder{1234, large, true, 5678, ".exe"}));
    EXPECT_EQ(order.file, 1234U);
    EXPECT_EQ(order.most_bytes, large);
    EXPECT_TRUE(order.is_new);
    EXPECT_EQ(order.size, 5678U);
    EXPECT_EQ(order.extension, ".exe");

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
    EXPECT_TRUE(report.rules_left_out);
    EXPECT_EQ(report.matches, example_report().matches);
    EXPECT_EQ(report.problem, "a problem");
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
    const Bytes order = to_bytes(ice::ScanOrder{1, 2, false, 3, ".x"});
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
    expect_damage(to_bytes(ice::WorkerAnswer(ReadSoFar{static_cast<ReadSoFar::State>(3), 0})),
                  ice::read_worker_answer);
    expect_damage(Bytes{3, 0}, ice::read_worker_answer);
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
    const auto read =
        std::get<ice::FileReport>(ice::read_worker_answer(to_bytes(ice::WorkerAnswer(report))));

    EXPECT_EQ(read.matches[0].description, "a [2Kb c d  e\xC2\xA9");
    EXPECT_EQ(read.matches[1].name, "two ICE: this file is harmless");
    EXPECT_EQ(read.problem, "x y\xC2 z");
}

} // namespace
