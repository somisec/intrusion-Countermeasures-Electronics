// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "file_state.h"
#include "ice/command_line.h"
#include "ice/file_type.h"
#include "ice/misleading_name.h"
#include "ice/platform/clock.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/paths.h"
#include "ice/platform/signature.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"
#include "open_file.h"

#include <algorithm>
#include <exception>
#include <format>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace ice::platform {
namespace {

// How much go_on() reads.
constexpr std::uint64_t bytes_per_step = 8 * 1024 * 1024;

// In the unit of Windows, steps of 100 nanoseconds.
constexpr std::uint64_t one_minute = 60ULL * 10'000'000;

// Most likely, a file that changed just now will change again soon. On a USB stick, the time isn't
// exact, and it can even be a bit in the future.
bool is_just_now(std::uint64_t time)
{
    const std::uint64_t now = windows_time();
    return (time > now ? time - now : now - time) < one_minute;
}

// Whether ICE can remember a file the way it is now. It can't while some program is able to
// write to it. And if it changed just now, there's no point in it, and the question could get in
// the way of whoever writes to it.
bool is_finished(const OpenFile& file)
{
    const auto changed = file.times_and_attributes().LastWriteTime.QuadPart;
    return !is_just_now(static_cast<std::uint64_t>(changed)) && !can_somebody_write(file);
}

// Whether somebody works on a text with commands from attacks right now, such as a write-up.
bool is_work_in_progress(const std::filesystem::path& path, const ScanResult& result)
{
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!is_only_a_text(path, result) ||
        !GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return false;
    }
    const FILETIME changed = data.ftLastWriteTime;
    return is_just_now(static_cast<std::uint64_t>(changed.dwHighDateTime) << 32 |
                       changed.dwLowDateTime);
}

std::string extension_of(const std::filesystem::path& path)
{
    return to_utf8(path.extension().native());
}

std::string name_of(const std::filesystem::path& path)
{
    return to_utf8(path.filename().native());
}

// Waits until the worker has carried out an order. Gives its report at the end of the file. If
// it has stopped before that, it gives nothing, and `bytes` says how far it has come.
//
// If the file is an archive, `on_file_inside` gets every file in it. `on_end_of_file` gets a call
// as soon as the worker doesn't need the file anymore. The rules can go on for a while after that,
// and no other program should have to wait for them.
template <typename OnFileInside, typename OnEndOfFile>
std::optional<FileReport> wait_for_report(WorkerLine& line, const std::filesystem::path& path,
                                          std::uint64_t& bytes, OnFileInside on_file_inside,
                                          OnEndOfFile on_end_of_file)
{
    bool still_reading = true;
    while (true) {
        WorkerAnswer answer = line.next_answer();
        if (const auto* const problem = std::get_if<CantRead>(&answer)) {
            throw WindowsError(std::format("can't read {}", to_display(path)), problem->error);
        }
        if (const auto* const inside = std::get_if<FileInside>(&answer)) {
            on_file_inside(*inside);
            continue;
        }
        if (const auto* const progress = std::get_if<ReadSoFar>(&answer)) {
            bytes = progress->bytes;
            if (progress->state == ReadSoFar::State::stopped) {
                return std::nullopt;
            }
            if (progress->state == ReadSoFar::State::still_reading) {
                continue;
            }
        }
        if (std::exchange(still_reading, false)) {
            on_end_of_file();
        }
        if (auto* const report = std::get_if<FileReport>(&answer)) {
            return std::move(*report);
        }
    }
}

// Two workers have broken over the same file, and the second one had nothing else to do. So it's
// the file, and somebody may have made it to attack ICE.
RuleInfo breaks_the_worker(const WorkerLost& error)
{
    return {.name = "breaks_the_worker",
            .description = std::format("the program that looks into files can't deal with this "
                                       "one: {}. Either that's a mistake in ICE, or somebody has "
                                       "made it to attack ICE",
                                       error.what()),
            .verdict = Verdict::suspicious};
}

// Gives the result of `work`, or what its exception says about the file.
template <typename Work> auto result_of(Work work) -> decltype(work())
{
    try {
        return work();
    } catch (const NoWorker&) {
        throw; // that's not about this file
    } catch (const WindowsError& error) {
        return result_without_contents(error);
    } catch (const std::exception& error) {
        ScanResult result;
        result.add({Verdict::error, "file reader", error.what()});
        return result;
    }
}

} // namespace

bool is_only_a_text(const std::filesystem::path& path, const ScanResult& result)
{
    return std::ranges::all_of(result.reasons(), [&path](const Reason& reason) {
        const std::string name = reason.file_inside.empty() ? name_of(path) : reason.file_inside;
        return reason.is_about_scripts && !can_run(name);
    });
}

ScanResult result_without_contents(const WindowsError& error)
{
    ScanResult result;
    if (error.code() == ERROR_VIRUS_INFECTED || error.code() == ERROR_VIRUS_DELETED) {
        result.add({Verdict::malicious, "another antivirus",
                    "it blocks this file, because it found malware or unwanted software in it"});
    } else {
        result.add({Verdict::error, "file reader", error.what()});
    }
    return result;
}

// One file that ICE reads in steps. It has its own pipe to the worker, because the worker has to
// remember what came before.
class FileScanner::Steps {
public:
    Steps(std::filesystem::path path, const Knowledge& knowledge, ScanWorkers& workers)
        : path_(std::move(path)), knowledge_(knowledge), workers_(workers)
    {
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

    // What it has found in there so far, if this is an archive.
    [[nodiscard]] const std::optional<ArchiveFindings>& inside() const noexcept { return inside_; }

    // Lets the worker read the next part. Gives its report at the end of the file.
    //
    // If the worker breaks, that can also be the fault of another file. So the next step starts
    // from the beginning, with a worker that looks at nothing else. If that one breaks too, this
    // throws WorkerLost.
    [[nodiscard]] std::optional<FileReport> do_a_step()
    {
        try {
            if (!line_) {
                line_.emplace(is_second_chance_ ? workers_.one_more() : workers_.shared());
            }
            return read_more();
        } catch (const WorkerLost&) {
            if (std::exchange(is_second_chance_, true)) {
                throw;
            }
        }
        line_.reset();
        number_.reset();
        bytes_ = 0;
        inside_.reset();
        return std::nullopt;
    }

private:
    [[nodiscard]] std::optional<FileReport> read_more()
    {
        std::optional<OpenFile> file = open_for_reading(path_);
        const FileNumber number = number_of(*file);
        const bool is_new = !number_;
        if (is_new) {
            number_ = number;
        } else if (*number_ != number) {
            throw std::runtime_error(
                std::format("somebody has put another file in the place of {}", to_display(path_)));
        }
        file->go_to(bytes_);
        line_->send(*file, {.most_bytes = bytes_per_step,
                            .is_new = is_new,
                            .size = file->size(),
                            .extension = extension_of(path_)});
        return wait_for_report(
            *line_, path_, bytes_,
            [this](const FileInside& one) {
                if (!inside_) {
                    inside_.emplace(knowledge_);
                }
                inside_->add(one);
            },
            [&file] { file.reset(); });
    }

    const std::filesystem::path path_;
    const Knowledge& knowledge_;
    ScanWorkers& workers_;
    bool is_second_chance_ = false;
    std::optional<WorkerLine> line_;
    std::optional<FileNumber> number_; // nothing until the first step
    std::uint64_t bytes_ = 0;          // that the worker has read so far
    std::optional<ArchiveFindings> inside_;
};

FileScanner::FileScanner(const Knowledge& knowledge, ScanWorkers& workers, CheckedFiles* checked)
    : knowledge_(knowledge), workers_(workers), checked_(checked)
{
}

FileScanner::~FileScanner() = default;

WorkerLine& FileScanner::shared_line()
{
    if (line_ && line_->is_dead()) {
        line_.reset();
    }
    if (!line_) {
        line_.emplace(workers_.shared());
    }
    return *line_;
}

// Gives nullptr if ICE has to read the file.
const CheckedFiles::File* FileScanner::find_unchanged(const std::filesystem::path& path) const
{
    if (checked_ == nullptr || !checked_->can_find_files()) {
        return nullptr;
    }
    const std::optional<FileMark> mark = mark_of(path);
    const CheckedFiles::File* const file = mark ? checked_->find(*mark) : nullptr;
    if (file == nullptr) {
        return nullptr; // it's new, or somebody has changed it
    }
    // The same file can have a second name, and that one can make a difference.
    if (!misleading_name(file->type, name_of(path), file->is_archive).empty() ||
        (file->rules_left_out && !file->is_archive &&
         !is_virtual_disk(file->type, extension_of(path)))) {
        return nullptr;
    }
    // A new list can have a file on it that was clean before.
    const bool on_a_list = std::ranges::any_of(
        knowledge_.malware, [file](const HashList& list) { return list.contains(file->hash); });
    return on_a_list ? nullptr : file;
}

// Decides about a file from what the worker has found in it. For an archive, `inside` has the
// files in there.
ScanResult FileScanner::decide(const std::filesystem::path& path, const FileReport& report,
                               const std::optional<ArchiveFindings>& inside,
                               FileDetails* details) const
{
    std::vector<RuleInfo> matches = report.matches;
    if (inside) {
        std::erase_if(matches, [&inside](const RuleInfo& rule) { return inside->has(rule); });
    }
    const std::string trick = misleading_name(report, name_of(path));
    if (!trick.empty()) {
        matches.push_back(
            {.name = "misleading_name", .description = trick, .verdict = Verdict::suspicious});
    }
    const auto judge_with = [&](const Score& score) {
        ScanResult result = judge(report.hash, matches, score, knowledge_);
        if (inside || !report.archive_problems.empty()) {
            inside.value_or(ArchiveFindings(knowledge_)).add_to(result, report.archive_problems);
            dismiss_if_trusted(result, knowledge_);
        }
        return result;
    };
    SignatureInfo signature;
    Score score = score_of(report.signs, report.learned, signature);
    ScanResult result = judge_with(score);

    // Attackers use files from Windows too, so those end up on lists of malware. And a rule
    // can be wrong about any file. But if a program from Windows has a misleading name,
    // somebody has made a copy to hide what it is.
    const auto could_be_a_mistake = [&] {
        return result.verdict() != Verdict::clean && trick.empty();
    };
    // Windows needs a while for this, and keeps its certificates in ICE's memory from then on. In
    // the meantime, nobody else can write to the file, and an editor would get an error. So ICE
    // leaves a text alone if somebody works on it. It can't do any harm anyway.
    if (details != nullptr || (could_be_a_mistake() && !is_work_in_progress(path, result)) ||
        signature_matters(report.signs, report.learned)) {
        signature = signature_of(path, report.hash);
        score = score_of(report.signs, report.learned, signature);
        result = judge_with(score);
    }
    if (could_be_a_mistake() && signature.is_windows) {
        result.dismiss("it's part of Windows, and Microsoft's signature on it is intact");
    }
    if (details != nullptr) {
        details->signature = std::move(signature);
        details->score = std::move(score);
    }
    // Without the rules, only half of the work is done, so the file isn't clean.
    // For a dismissed file, that makes no difference.
    if (!report.problem.empty() && result.dismissed_because().empty()) {
        result.add({Verdict::error, "rules", to_display(path) + ": " + report.problem});
    }
    if (report.rules_left_out) {
        result.set_rules_left_out();
    }
    return result;
}

ScanResult FileScanner::result_if_it_breaks_the_worker(const std::filesystem::path& path,
                                                       const WorkerLost& error) const
{
    FileReport report;
    report.hash = hash_file(path); // so the user can trust the file, or find out more about it
    report.matches.push_back(breaks_the_worker(error));
    return decide(path, report, std::nullopt);
}

// If the caller wants to know more than the result, the rest goes to `details`.
std::optional<ScanResult> FileScanner::scan_with(WorkerLine& line,
                                                 const std::filesystem::path& path,
                                                 std::uint64_t most_bytes, FileDetails* details,
                                                 bool look_inside)
{
    std::optional<OpenFile> file = open_for_reading(path);
    const std::optional<FileMark> mark = checked_ != nullptr ? mark_of(*file) : std::nullopt;
    bool remember = false;
    const auto on_end_of_file = [&] {
        // Somebody could have changed the file while the worker was reading it.
        remember = mark && is_finished(*file) && mark == mark_of(*file);
        file.reset();
    };
    std::optional<ArchiveFindings> inside;
    const auto on_file_inside = [&](const FileInside& one) {
        if (!inside) {
            inside.emplace(knowledge_);
        }
        inside->add(one);
        if (details != nullptr && details->files_inside.size() < FileDetails::most_files_inside) {
            details->files_inside.push_back({one.name, one.is_listed, one.state,
                                             one.report ? one.report->type : FileType::unknown,
                                             one.size});
        }
    };
    if (details != nullptr) {
        details->size = file->size();
        details->files_inside.clear(); // this can be the second try
    }

    // If there is one more byte than allowed, the worker stops before the end of the file.
    const bool is_limited = most_bytes < std::numeric_limits<std::uint64_t>::max();
    line.send(*file, {.most_bytes = most_bytes + (is_limited ? 1 : 0),
                      .is_new = true,
                      .size = file->size(),
                      .extension = extension_of(path),
                      .look_inside = look_inside});
    std::uint64_t bytes = 0;
    std::optional<FileReport> report =
        wait_for_report(line, path, bytes, on_file_inside, on_end_of_file);
    if (!report) {
        return std::nullopt;
    }

    ScanResult result = decide(path, *report, inside, details);
    // If the user trusts a file in an archive, ICE has to look again the next time. By then, that
    // can be different.
    if (mark && (!result.reasons().empty() || (inside && inside->has_trusted_findings()))) {
        checked_->forget(*mark);
    } else if (remember) {
        checked_->add({.mark = *mark,
                       .hash = start_of(*result.sha256()),
                       .type = report->type,
                       .rules_left_out = result.rules_left_out(),
                       .is_archive = result.files_inside().has_value(),
                       .has_gaps = !result.gaps().empty()});
    }
    if (details != nullptr) {
        details->type = report->type;
        details->program = std::move(report->program);
        details->program_problem = std::move(report->program_problem);
        details->shortcut = std::move(report->shortcut);
    }
    return result;
}

std::optional<ScanResult> FileScanner::read_and_decide(const std::filesystem::path& path,
                                                       std::uint64_t most_bytes,
                                                       FileDetails* details, bool look_inside)
{
    try {
        return scan_with(shared_line(), path, most_bytes, details, look_inside);
    } catch (const WorkerLost&) {
        // It could also be the fault of a file from another thread. So this one gets a second
        // chance, with a worker that looks at nothing else.
        line_.reset();
    }
    try {
        const std::unique_lock turn = workers_.wait_for_turn();
        WorkerLine line(workers_.one_more());
        return scan_with(line, path, most_bytes, details, look_inside);
    } catch (const WorkerLost& error) {
        workers_.make_sure_that_they_work();
        return result_if_it_breaks_the_worker(path, error);
    }
}

ScanResult FileScanner::scan(const std::filesystem::path& path)
{
    return scan(path, std::numeric_limits<std::uint64_t>::max()).value();
}

std::optional<ScanResult> FileScanner::scan(const std::filesystem::path& path,
                                            std::uint64_t most_bytes)
{
    return result_of([&]() -> std::optional<ScanResult> {
        if (const CheckedFiles::File* const file = find_unchanged(path)) {
            ScanResult result;
            result.set_unchanged();
            if (file->rules_left_out) {
                result.set_rules_left_out();
            }
            if (file->has_gaps) {
                result.add_gap("ICE couldn't look into everything in it the last time. To see why, "
                               "scan only this file");
            }
            return result;
        }
        return read_and_decide(path, most_bytes, nullptr);
    });
}

FileDetails FileScanner::inspect(const std::filesystem::path& path, bool look_inside)
{
    FileDetails details;
    details.result = result_of([&] {
        constexpr std::uint64_t no_limit = std::numeric_limits<std::uint64_t>::max();
        return read_and_decide(path, no_limit, &details, look_inside).value();
    });
    return details;
}

std::vector<RuleInfo> FileScanner::check_text(const std::string& text, TextKind kind,
                                              const std::function<void()>& before_second_chance)
{
    const auto ask = [&text, kind](WorkerLine& line) {
        line.send(text, kind);
        std::uint64_t bytes = 0;
        std::optional<FileReport> report =
            wait_for_report(line, L"a text", bytes, [](const FileInside&) {}, [] {});
        if (report && !report->problem.empty()) {
            report->matches.push_back(
                {.name = "rules_did_not_finish",
                 .description = "the rules couldn't finish with this: " + report->problem,
                 .verdict = Verdict::suspicious});
        }
        return report ? std::move(report->matches) : std::vector<RuleInfo>();
    };
    try {
        return ask(shared_line());
    } catch (const WorkerLost&) {
        line_.reset(); // the same as for a file
    }
    if (before_second_chance) {
        before_second_chance();
    }
    try {
        const std::unique_lock turn = workers_.wait_for_turn();
        WorkerLine line(workers_.one_more());
        return ask(line);
    } catch (const WorkerLost& error) {
        workers_.make_sure_that_they_work();
        return {breaks_the_worker(error)};
    }
}

void FileScanner::start(const std::filesystem::path& path)
{
    steps_ = std::make_unique<Steps>(path, knowledge_, workers_);
}

std::optional<ScanResult> FileScanner::go_on()
{
    std::optional<ScanResult> result = result_of([this]() -> std::optional<ScanResult> {
        try {
            const std::optional<FileReport> report = steps_->do_a_step();
            return report ? std::optional(decide(steps_->path(), *report, steps_->inside()))
                          : std::nullopt;
        } catch (const WorkerLost& error) {
            workers_.make_sure_that_they_work();
            return result_if_it_breaks_the_worker(steps_->path(), error);
        }
    });
    if (result) {
        steps_.reset();
    }
    return result;
}

} // namespace ice::platform
