// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "file_state.h"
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

// Whether ICE can remember a file the way it is now. It can't while some program is able to
// write to it. And there's no point in it for a file that changed just now: most likely, it
// will change again soon, and the question could get in the way of whoever writes to it.
bool is_finished(const OpenFile& file)
{
    const auto changed =
        static_cast<std::uint64_t>(file.times_and_attributes().LastWriteTime.QuadPart);
    const std::uint64_t now = windows_time();
    const bool just_now = changed <= now && now - changed < one_minute;
    return !just_now && !can_somebody_write(file);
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
// `on_end_of_file` gets a call as soon as the worker doesn't need the file anymore. The rules
// can go on for a while after that, and no other program should have to wait for them.
template <typename OnEndOfFile>
std::optional<FileReport> wait_for_report(WorkerLine& line, const std::filesystem::path& path,
                                          std::uint64_t& bytes, OnEndOfFile on_end_of_file)
{
    bool still_reading = true;
    while (true) {
        WorkerAnswer answer = line.next_answer();
        if (const auto* const problem = std::get_if<CantRead>(&answer)) {
            throw WindowsError(std::format("can't read {}", to_display(path)), problem->error);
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
    Steps(std::filesystem::path path, ScanWorkers& workers)
        : path_(std::move(path)), workers_(workers)
    {
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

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
        return wait_for_report(*line_, path_, bytes_, [&file] { file.reset(); });
    }

    const std::filesystem::path path_;
    ScanWorkers& workers_;
    bool is_second_chance_ = false;
    std::optional<WorkerLine> line_;
    std::optional<FileNumber> number_; // nothing until the first step
    std::uint64_t bytes_ = 0;          // that the worker has read so far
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
    if (!misleading_name(file->type, name_of(path)).empty() ||
        (file->rules_left_out && !is_virtual_disk(file->type, extension_of(path)))) {
        return nullptr;
    }
    // A new list can have a file on it that was clean before.
    const bool on_a_list = std::ranges::any_of(
        knowledge_.malware, [file](const HashList& list) { return list.contains(file->hash); });
    return on_a_list ? nullptr : file;
}

// Decides about a file from what the worker has found in it.
ScanResult FileScanner::decide(const std::filesystem::path& path, const FileReport& report,
                               FileDetails* details) const
{
    std::vector<RuleInfo> matches = report.matches;
    const std::string trick = misleading_name(report.type, name_of(path));
    if (!trick.empty()) {
        matches.push_back(
            {.name = "misleading_name", .description = trick, .verdict = Verdict::suspicious});
    }
    SignatureInfo signature;
    Score score = score_of(report.signs, report.learned, signature);
    ScanResult result = judge(report.hash, matches, score, knowledge_);

    // Attackers use files from Windows too, so those end up on lists of malware. And a rule
    // can be wrong about any file. But if a program from Windows has a misleading name,
    // somebody has made a copy to hide what it is.
    const auto could_be_a_mistake = [&] {
        return result.verdict() != Verdict::clean && trick.empty();
    };
    // Windows needs a while for this, and keeps its certificates in ICE's memory from then on.
    if (details != nullptr || could_be_a_mistake() ||
        signature_matters(report.signs, report.learned)) {
        signature = signature_of(path, report.hash);
        score = score_of(report.signs, report.learned, signature);
        result = judge(report.hash, matches, score, knowledge_);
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

// Two workers have broken over this file, and the second one had nothing else to do. So it's
// the file, and somebody may have made it to attack ICE.
ScanResult FileScanner::result_if_it_breaks_the_worker(const std::filesystem::path& path,
                                                       const WorkerLost& error) const
{
    FileReport report;
    report.hash = hash_file(path); // so the user can trust the file, or find out more about it
    report.matches.push_back(
        {.name = "breaks_the_worker",
         .description = std::format("the program that looks into files can't deal with this one: "
                                    "{}. Either that's a mistake in ICE, or somebody has made the "
                                    "file to attack it",
                                    error.what()),
         .verdict = Verdict::suspicious});
    return decide(path, report);
}

// If the caller wants to know more than the result, the rest goes to `details`.
ScanResult FileScanner::scan_with(WorkerLine& line, const std::filesystem::path& path,
                                  std::uint64_t largest_size, FileDetails* details)
{
    std::optional<OpenFile> file = open_for_reading(path);
    const std::optional<FileMark> mark = checked_ != nullptr ? mark_of(*file) : std::nullopt;
    bool remember = false;
    const auto on_end_of_file = [&] {
        // Somebody could have changed the file while the worker was reading it.
        remember = mark && is_finished(*file) && mark == mark_of(*file);
        file.reset();
    };

    // If there is one more byte than allowed, the worker stops before the end of the file.
    const std::uint64_t most_bytes = largest_size + (largest_size + 1 != 0 ? 1 : 0);
    line.send(*file, {.most_bytes = most_bytes,
                      .is_new = true,
                      .size = file->size(),
                      .extension = extension_of(path),
                      .look_inside = details != nullptr});
    if (details != nullptr) {
        details->size = file->size();
    }
    std::uint64_t bytes = 0;
    std::optional<FileReport> report = wait_for_report(line, path, bytes, on_end_of_file);
    if (!report) {
        throw std::runtime_error(std::format("{} is too large", to_display(path)));
    }

    ScanResult result = decide(path, *report, details);
    if (mark && !result.reasons().empty()) {
        checked_->forget(*mark);
    } else if (remember) {
        checked_->add({*mark, start_of(*result.sha256()), report->type, result.rules_left_out()});
    }
    if (details != nullptr) {
        details->type = report->type;
        details->program = std::move(report->program);
        details->program_problem = std::move(report->program_problem);
    }
    return result;
}

ScanResult FileScanner::read_and_decide(const std::filesystem::path& path,
                                        std::uint64_t largest_size, FileDetails* details)
{
    try {
        return scan_with(shared_line(), path, largest_size, details);
    } catch (const WorkerLost&) {
        // It could also be the fault of a file from another thread. So this one gets a second
        // chance, with a worker that looks at nothing else.
        line_.reset();
    }
    try {
        const std::unique_lock turn = workers_.wait_for_turn();
        WorkerLine line(workers_.one_more());
        return scan_with(line, path, largest_size, details);
    } catch (const WorkerLost& error) {
        workers_.make_sure_that_they_work();
        return result_if_it_breaks_the_worker(path, error);
    }
}

ScanResult FileScanner::scan(const std::filesystem::path& path, std::uint64_t largest_size)
{
    return result_of([&]() -> ScanResult {
        if (const CheckedFiles::File* const file = find_unchanged(path)) {
            ScanResult result;
            result.set_unchanged();
            if (file->rules_left_out) {
                result.set_rules_left_out();
            }
            return result;
        }
        return read_and_decide(path, largest_size, nullptr);
    });
}

FileDetails FileScanner::inspect(const std::filesystem::path& path)
{
    FileDetails details;
    details.result = result_of(
        [&] { return read_and_decide(path, std::numeric_limits<std::uint64_t>::max(), &details); });
    return details;
}

void FileScanner::start(const std::filesystem::path& path)
{
    steps_ = std::make_unique<Steps>(path, workers_);
}

std::optional<ScanResult> FileScanner::go_on()
{
    std::optional<ScanResult> result = result_of([this]() -> std::optional<ScanResult> {
        try {
            const std::optional<FileReport> report = steps_->do_a_step();
            return report ? std::optional(decide(steps_->path(), *report)) : std::nullopt;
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
