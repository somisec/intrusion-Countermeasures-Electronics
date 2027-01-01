// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/archive_findings.h"

#include "ice/hash_list.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace {

using ice::ArchiveFindings;
using ice::ArchiveProblem;
using ice::FileInside;
using ice::FileReport;
using ice::Verdict;
using State = FileInside::State;

constexpr ice::Sha256Digest malware{1, 2, 3};
constexpr ice::Sha256Digest trusted{4, 5, 6};

class Findings : public testing::Test {
protected:
    Findings()
    {
        knowledge_.malware.emplace_back("my list", std::vector{ice::start_of(malware)});
        knowledge_.trusted = {"trusted", {ice::start_of(trusted)}};
    }

    void add(std::string name, FileReport report = {})
    {
        findings_.add({.name = std::move(name), .report = std::move(report)});
    }
    void add_unreadable(std::string name, State state)
    {
        findings_.add({.name = std::move(name), .state = state, .report = {}});
    }

    [[nodiscard]] ice::ScanResult result(const std::vector<ArchiveProblem>& problems = {}) const
    {
        ice::ScanResult result;
        findings_.add_to(result, problems);
        return result;
    }

    ice::Knowledge knowledge_;
    ArchiveFindings findings_{knowledge_};
};

// A report with only one thing in it.
template <typename Member> FileReport report_with(Member FileReport::*member, Member value)
{
    FileReport report;
    report.*member = std::move(value);
    return report;
}

FileReport suspicious_report()
{
    FileReport report;
    report.matches = {{.name = "rule_1", .description = "It's strange"}};
    return report;
}

TEST_F(Findings, KnowShortcutsThatLookLikeADocument)
{
    FileReport report;
    report.type = ice::FileType::shortcut;
    report.shortcut = {.targets = {"cmd.exe"}};
    add("folder/invoice.pdf.lnk", report);
    EXPECT_EQ(result().verdict(), Verdict::suspicious);
    ASSERT_EQ(result().reasons().size(), 1U);
    EXPECT_EQ(result().reasons()[0].file_inside, "folder/invoice.pdf.lnk");
}

TEST_F(Findings, AreEmptyForAHarmlessArchive)
{
    add("a.txt");
    add("b.txt");
    const ice::ScanResult all = result();
    EXPECT_EQ(all.verdict(), Verdict::clean);
    EXPECT_EQ(all.files_inside(), 2U);
    EXPECT_TRUE(all.gaps().empty());
    EXPECT_FALSE(all.rules_left_out());
    EXPECT_FALSE(findings_.has_trusted_findings());
}

TEST_F(Findings, SayWhichFileItIs)
{
    add("a.txt");
    add("folder/shell.php", suspicious_report());
    add("inner.zip > evil.txt", report_with(&FileReport::hash, malware));
    const ice::ScanResult all = result();

    EXPECT_EQ(all.verdict(), Verdict::malicious);
    ASSERT_EQ(all.reasons().size(), 2U);
    EXPECT_EQ(all.reasons()[0].file_inside, "inner.zip > evil.txt"); // the worst one comes first
    EXPECT_EQ(all.reasons()[0].detail, "found on the list: my list");
    EXPECT_EQ(all.reasons()[1].file_inside, "folder/shell.php");
    EXPECT_EQ(all.reasons()[1].detail, "It's strange (rule_1)");
    EXPECT_EQ(all.files_inside(), 3U);
    EXPECT_TRUE(findings_.has({.name = "rule_1", .description = ""}));
    EXPECT_FALSE(findings_.has({.name = "rule_2", .description = ""}));
}

TEST_F(Findings, LeaveOutWhatTheUserTrusts)
{
    FileReport report = suspicious_report();
    report.hash = trusted;
    add("shell.php", report);
    EXPECT_EQ(result().verdict(), Verdict::clean);
    EXPECT_TRUE(result().reasons().empty());
    EXPECT_TRUE(findings_.has_trusted_findings());
}

TEST_F(Findings, KnowNamesThatLie)
{
    add("docs/invoice.pdf", report_with(&FileReport::type, ice::FileType::windows_program));
    // Nobody can look into these two, but the name says enough.
    add_unreadable("inner.zip > invoice.pdf.exe", State::needs_password);
    add_unreadable("setup.exe", State::needs_password);
    const ice::ScanResult all = result();

    EXPECT_EQ(all.verdict(), Verdict::suspicious);
    ASSERT_EQ(all.reasons().size(), 2U);
    EXPECT_EQ(all.reasons()[0].file_inside, "docs/invoice.pdf");
    EXPECT_NE(all.reasons()[0].detail.find("it has the name of a document"), std::string::npos);
    EXPECT_EQ(all.reasons()[1].file_inside, "inner.zip > invoice.pdf.exe");
    EXPECT_NE(all.reasons()[1].detail.find("Windows normally hides the end"), std::string::npos);
}

TEST_F(Findings, AcceptProgramsThatAreArchivesToo)
{
    FileReport report;
    report.type = ice::FileType::windows_program;
    report.is_archive = true;
    add("library.zip", report);
    EXPECT_EQ(result().verdict(), Verdict::clean);
    report.is_archive = false;
    add("other.zip", report);
    ASSERT_EQ(result().reasons().size(), 1U);
    EXPECT_EQ(result().reasons()[0].file_inside, "other.zip");
}

// On the disk, a genuine signature would end the warning, and a fake one would make it worse.
TEST_F(Findings, AreCarefulWithSignaturesThatNobodyCanCheck)
{
    FileReport report;
    report.type = ice::FileType::windows_program;
    report.learned = {.points = 150, .evidence = {{ice::Topic::form, 150, ""}}};
    add("unsigned.exe", report);
    report.has_signature = true;
    add("signed.exe", report);
    const ice::ScanResult all = result();
    ASSERT_EQ(all.reasons().size(), 1U);
    EXPECT_EQ(all.reasons()[0].file_inside, "unsigned.exe");
    EXPECT_EQ(all.reasons()[0].source, "score");
}

TEST_F(Findings, SayWhatNobodyCouldCheck)
{
    add_unreadable("a.txt", State::needs_password);
    EXPECT_EQ(result().gaps(), (std::vector<std::string>{
                                   "1 file in it needs a password, so ICE can't look into it"}));
    add_unreadable("b.txt", State::needs_password);
    add_unreadable("c.txt", State::unknown_method);
    add_unreadable("d.txt", State::missing);
    findings_.add({.name = "e.txt", .state = State::damaged, .report = FileReport()});
    add("f.txt", report_with(&FileReport::problem, std::string("no memory left")));
    const ice::ScanResult all =
        result({ArchiveProblem::list_damaged, ArchiveProblem::too_many_files});

    EXPECT_EQ(all.verdict(), Verdict::clean);
    EXPECT_EQ(all.files_inside(), 6U);
    EXPECT_EQ(all.gaps(), (std::vector<std::string>{
                              "2 files in it need a password, so ICE can't look into them",
                              "1 file in it is packed in a way that ICE doesn't know",
                              "1 file in it is damaged, so ICE has only seen a part of it",
                              "1 file in it is missing. There is only a name",
                              "the rules couldn't check everything in it: no memory left",
                              "the list of its files is damaged, so ICE has searched for them",
                              "there are too many files in it, so ICE has left out some of them",
                          }));
}

// Whoever makes an archive like that wants to hide something from ICE.
TEST_F(Findings, WarnAboutArchivesThatKeepIceBusy)
{
    for (const auto& [problem, text] :
         {std::pair{ArchiveProblem::too_deep, "that goes on for so long that ICE stopped"},
          std::pair{ArchiveProblem::too_much, "far more than any normal archive, so ICE stopped"},
          std::pair{ArchiveProblem::too_slow,
                    "need far too long for the files in it, so ICE stopped"},
          std::pair{ArchiveProblem::old_method, "nobody has used since 1993"}}) {
        const ice::ScanResult all = result({problem});
        EXPECT_EQ(all.verdict(), Verdict::suspicious);
        ASSERT_EQ(all.reasons().size(), 1U);
        EXPECT_EQ(all.reasons()[0].source, "archive");
        EXPECT_NE(all.reasons()[0].detail.find(text), std::string::npos) << text;
    }
}

// There can be thousands of them, but nobody wants to read that.
TEST_F(Findings, OnlyShowTheFirstOnes)
{
    for (int i = 0; i < 1000; ++i) {
        if (i == 21) {
            EXPECT_EQ(result().reasons().back().detail, "1 file in it is suspicious as well");
        }
        add(std::to_string(i) + ".php", suspicious_report());
    }
    add("evil.txt", report_with(&FileReport::hash, malware));
    const ice::ScanResult all = result();

    EXPECT_EQ(all.verdict(), Verdict::malicious);
    ASSERT_EQ(all.reasons().size(), 1 + ArchiveFindings::most_findings + 1);
    EXPECT_EQ(all.reasons().front().file_inside, "evil.txt");
    EXPECT_EQ(all.reasons().back().detail, "980 files in it are suspicious as well");
    EXPECT_EQ(all.files_inside(), 1001U);
}

TEST_F(Findings, SayThatADiskWasLeftOut)
{
    add("kali.vdi", report_with(&FileReport::rules_left_out, true));
    EXPECT_TRUE(result().rules_left_out());
}

} // namespace
