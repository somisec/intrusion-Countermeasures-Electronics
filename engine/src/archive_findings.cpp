// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/archive_findings.h"

#include "ice/misleading_name.h"
#include "ice/score.h"

#include <format>
#include <string_view>
#include <utility>

namespace ice {
namespace {

// "1 file in it needs", or "7 files in it need"
std::string files_that(std::uint64_t count, std::string_view one_does, std::string_view many_do)
{
    return count == 1 ? std::format("1 file in it {}", one_does)
                      : std::format("{} files in it {}", count, many_do);
}

Reason to_reason(ArchiveProblem problem)
{
    switch (problem) {
    case ArchiveProblem::too_deep:
        return {Verdict::suspicious, "archive",
                "there are archives in archives in it, and that goes on for so long that ICE "
                "stopped. Somebody can make a file like that to hide something"};
    case ArchiveProblem::too_much:
        return {Verdict::suspicious, "archive",
                "it unpacks to far more than any normal archive, so ICE stopped. Such zip bombs "
                "are made to keep an antivirus busy"};
    case ArchiveProblem::old_method:
        return {
            Verdict::suspicious, "archive",
            "a large file in it is packed with a method that nobody has used since 1993, so ICE "
            "can't look into it. Somebody can do that to hide something"};
    default:
        return {Verdict::suspicious, "archive",
                "the rules need far too long for the files in it, so ICE stopped. Somebody can "
                "make an archive like that to hide something"};
    }
}

} // namespace

void ArchiveFindings::add(const FileInside& file)
{
    ++files_;
    ++counts_[static_cast<std::size_t>(file.state)];

    const std::string_view name = last_name_of(file.name);
    const FileType type = file.report ? file.report->type : type_from_name(name);
    const bool is_archive = file.report && file.report->is_archive;
    std::vector<RuleInfo> matches;
    if (file.report) {
        matches = file.report->matches;
    }
    if (std::string trick = misleading_name(type, name, is_archive); !trick.empty()) {
        matches.push_back({.name = "misleading_name",
                           .description = std::move(trick),
                           .verdict = Verdict::suspicious});
    }

    ScanResult result;
    if (file.report) {
        SignatureInfo signature;
        if (file.report->has_signature) {
            signature.state = SignatureInfo::State::unchecked;
        }
        const Score score = score_of(file.report->signs, file.report->learned, signature);
        result = judge(file.report->hash, matches, score, knowledge_);
        rules_left_out_ |= file.report->rules_left_out;
        if (!file.report->problem.empty() && result.dismissed_because().empty()) {
            ++files_with_rule_problem_;
            if (rule_problem_.empty()) {
                rule_problem_ = file.report->problem;
            }
        }
    } else {
        for (const RuleInfo& match : matches) {
            result.add({match.verdict, "rule", match.description});
        }
    }
    has_trusted_findings_ |= !result.dismissed_because().empty();
    if (result.verdict() == Verdict::clean) {
        return;
    }
    Findings& findings = result.verdict() == Verdict::malicious ? malicious_ : suspicious_;
    ++findings.files;
    if (findings.files_shown < most_findings) {
        ++findings.files_shown;
        for (const RuleInfo& match : matches) {
            rules_.insert(match.name);
        }
        for (Reason reason : result.reasons()) {
            reason.file_inside = file.name;
            findings.reasons.push_back(std::move(reason));
        }
    }
}

bool ArchiveFindings::has(const RuleInfo& rule) const
{
    return rules_.contains(rule.name);
}

void ArchiveFindings::add_to(ScanResult& result, std::span<const ArchiveProblem> problems) const
{
    result.set_files_inside(files_);
    if (rules_left_out_) {
        result.set_rules_left_out();
    }
    for (const auto& [findings, verdict] : {std::pair(&malicious_, Verdict::malicious),
                                            std::pair(&suspicious_, Verdict::suspicious)}) {
        for (const Reason& reason : findings->reasons) {
            result.add(reason);
        }
        if (const std::uint64_t more = findings->files - findings->files_shown; more > 0) {
            result.add(
                {verdict, "archive",
                 files_that(more, "is", "are") + std::format(" {} as well", to_string(verdict))});
        }
    }

    using State = FileInside::State;
    if (const std::uint64_t count = count_of(State::needs_password); count > 0) {
        result.add_gap(files_that(count, "needs", "need") + " a password, so ICE can't look into " +
                       (count == 1 ? "it" : "them"));
    }
    if (const std::uint64_t count = count_of(State::unknown_method); count > 0) {
        result.add_gap(files_that(count, "is", "are") + " packed in a way that ICE doesn't know");
    }
    if (const std::uint64_t count = count_of(State::damaged); count > 0) {
        result.add_gap(files_that(count, "is", "are") +
                       " damaged, so ICE has only seen a part of " + (count == 1 ? "it" : "them"));
    }
    if (const std::uint64_t count = count_of(State::missing); count > 0) {
        result.add_gap(files_that(count, "is", "are") + " missing. There is only a name");
    }
    if (files_with_rule_problem_ > 0) {
        result.add_gap(std::format("the rules couldn't check everything in it: {}", rule_problem_));
    }
    for (const ArchiveProblem problem : problems) {
        if (problem == ArchiveProblem::list_damaged) {
            result.add_gap("the list of its files is damaged, so ICE has searched for them");
        } else if (problem == ArchiveProblem::too_many_files) {
            result.add_gap("there are too many files in it, so ICE has left out some of them");
        } else {
            result.add(to_reason(problem));
        }
    }
}

} // namespace ice
