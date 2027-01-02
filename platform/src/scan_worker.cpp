// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/scan_worker.h"

#include "ice/archive_limits.h"
#include "ice/byte_io.h"
#include "ice/platform/background.h"
#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"
#include "locked_process.h"
#include "open_file.h"
#include "pipe.h"
#include "processor.h"

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <format>
#include <limits>
#include <string>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace ice::platform {
namespace {

// Nobody reads more than this about a single file. If somebody has taken over the worker, it
// can't fill ICE's memory or the user's screen. Everything that ProgramLimits allows for the
// inside of a program fits in here.
constexpr std::size_t largest_answer = 8 * 1024 * 1024;

// The rules of the user can be larger. ICE has written these messages itself.
constexpr std::size_t largest_setup = 1024 * 1024 * 1024;

constexpr std::chrono::milliseconds longest_start = std::chrono::minutes(1);

// Gives another program the right to use something that ICE has open.
HANDLE duplicate(HANDLE handle, HANDLE process, DWORD access, DWORD options)
{
    HANDLE copy = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), handle, process, &copy, access, FALSE, options)) {
        throw WorkerLost("it has ended");
    }
    return copy;
}

bool is_on_another_pc(const std::filesystem::path& path)
{
    std::wstring drive(path.native().size() + 2, L'\0'); // for example C:\ .
    return GetVolumePathNameW(path.c_str(), drive.data(), static_cast<DWORD>(drive.size())) &&
           GetDriveTypeW(drive.c_str()) == DRIVE_REMOTE;
}

std::uint64_t to_number(HANDLE handle)
{
    return reinterpret_cast<std::uintptr_t>(handle);
}

// Whether it says what is inside a program.
bool has_details(const FileReport& report)
{
    return report.program || !report.program_problem.empty();
}

} // namespace

std::filesystem::path WorkerSettings::program_of_ice()
{
    return path_of_this_program().parent_path() / L"ice-worker.exe";
}

WorkerSetup WorkerSettings::to_setup() const
{
    return {ICE_VERSION, engine, builtin_rules, rule_files};
}

ScanWorker::ScanWorker(const WorkerSettings& settings)
    : patience_(std::make_shared<Patience>(settings.longest_silence))
{
    std::error_code ignored;
    if (!std::filesystem::exists(settings.program, ignored)) {
        throw NoWorker(std::format("{} is missing. It has to be in the same folder as the other "
                                   "programs of ICE",
                                   to_display(settings.program)));
    }
    WorkerReady ready;
    try {
        ready = set_up(settings);
    } catch (const WindowsError& error) {
        if (error.code() == ERROR_ACCESS_DENIED && is_on_another_pc(settings.program)) {
            throw NoWorker("Windows doesn't start the sandbox from a folder on another PC. Copy "
                           "ICE to this one");
        }
        throw NoWorker(error.what());
    } catch (const std::exception& error) { // from the pipe, or a message that makes no sense
        // In the sandbox, no memory can become code. But Windows translates all the time there.
        if (settings.sandbox && has_arm_processor()) {
            throw NoWorker("the sandbox doesn't work on a PC with an ARM processor yet. With "
                           "--no-sandbox, ICE can look into files without it, but that's less "
                           "safe");
        }
        throw NoWorker(
            std::format("{} doesn't work: {}", to_display(settings.program), error.what()));
    }
    if (!ready.problem.empty()) {
        throw NoWorker(ready.problem);
    }
    rule_count_ = std::move(ready.rule_count);
}

ScanWorker::~ScanWorker() = default;

WorkerReady ScanWorker::set_up(const WorkerSettings& settings)
{
    PipeEnds ends = make_pipe(true);
    process_ = std::make_unique<LockedProcess>(
        settings.program, ends.theirs.get(),
        LockedProcess::Settings{settings.sandbox, settings.in_background});
    {
        // The worker has its own copy now. If ICE kept this one, it wouldn't notice when the
        // worker ends.
        const UniqueHandle not_needed_anymore = std::move(ends.theirs);
    }
    // On a slow PC, Windows can need a while to start a program.
    main_pipe_ = std::make_unique<Pipe>(
        std::move(ends.ours), largest_setup,
        std::make_shared<Patience>(std::max(settings.longest_silence, longest_start)));
    main_pipe_->send(to_bytes(settings.to_setup()));
    WorkerReady ready = read_worker_ready(main_pipe_->receive());
    if (ready.problem.empty() && ready.rule_count.size() != settings.rule_files.size()) {
        throw DamagedData("it has other rules than it should have");
    }
    return ready;
}

std::unique_ptr<Pipe> ScanWorker::new_pipe()
{
    PipeEnds ends = make_pipe(false);
    const std::uint64_t number =
        to_number(duplicate(ends.theirs.get(), process_->handle(), 0, DUPLICATE_SAME_ACCESS));
    ByteWriter message;
    message.number64(number);
    const std::scoped_lock lock(one_at_a_time_);
    try {
        main_pipe_->send(message.result());
    } catch (const std::exception& error) {
        give_up(error);
    }
    return std::make_unique<Pipe>(std::move(ends.ours), largest_answer, patience_);
}

std::uint64_t ScanWorker::give(const OpenFile& file) const
{
    return to_number(duplicate(file.handle(), process_->handle(), FILE_READ_DATA | SYNCHRONIZE, 0));
}

bool ScanWorker::has_ended() const noexcept
{
    return process_->has_ended();
}

void ScanWorker::give_up(const std::exception& problem) const
{
    // Either it has ended anyway, or nobody should listen to it anymore.
    const std::uint32_t error = process_->end();
    throw WorkerLost(error != 0 ? std::format("it has ended with the error {:#x}", error)
                                : problem.what());
}

std::shared_ptr<ScanWorker> ScanWorkers::shared()
{
    const std::scoped_lock lock(mutex_);
    std::shared_ptr<ScanWorker> worker = shared_.lock();
    if (!worker || worker->has_ended()) {
        worker = std::make_shared<ScanWorker>(settings_);
        shared_ = worker;
    }
    return worker;
}

void ScanWorkers::make_sure_that_they_work()
{
    if (they_work_) {
        return;
    }
    const std::filesystem::path harmless = path_of_this_program();
    try {
        WorkerLine line(one_more());
        const OpenFile file = open_for_reading(harmless);
        line.send(file, {.most_bytes = std::numeric_limits<std::uint64_t>::max(),
                         .size = file.size(),
                         .extension = ".exe"});
        while (!std::holds_alternative<FileReport>(line.next_answer())) {
        }
    } catch (const WorkerLost& error) {
        throw NoWorker(std::format("{} doesn't work: {}. Maybe another security program stops it",
                                   to_display(settings_.program), error.what()));
    }
    they_work_ = true;
}

WorkerLine::WorkerLine(std::shared_ptr<ScanWorker> worker)
    : worker_(std::move(worker)), pipe_(worker_->new_pipe())
{
}

WorkerLine::~WorkerLine() = default;
WorkerLine::WorkerLine(WorkerLine&&) noexcept = default;

void WorkerLine::send(const OpenFile& file, ScanOrder order)
{
    bytes_ = order.is_new ? 0 : bytes_;
    stop_at_ =
        bytes_ + std::min(order.most_bytes, std::numeric_limits<std::uint64_t>::max() - bytes_);
    if (order.is_new) {
        looks_inside_ = order.look_inside;
        files_left_ = ArchiveLimits().most_files(order.size);
        bytes_left_ = largest_answer;
    }
    order.file = worker_->give(file);
    send(order);
}

void WorkerLine::send(std::string text, TextKind kind)
{
    bytes_ = 0;
    stop_at_ = text.size();
    looks_inside_ = false;
    files_left_ = 0;
    ScanOrder order;
    order.text = std::move(text);
    order.text_kind = kind;
    send(order);
}

void WorkerLine::send(const ScanOrder& order)
{
    try {
        pipe_->send(to_bytes(order));
    } catch (const std::exception& error) {
        worker_->give_up(error);
    }
}

// Without this, somebody who has taken over the worker could say "not done yet" forever.
void WorkerLine::check(const ReadSoFar& progress)
{
    const bool has_stopped = progress.state == ReadSoFar::State::stopped;
    const bool goes_on = progress.state == ReadSoFar::State::still_reading;
    if (progress.bytes > stop_at_ || progress.bytes < bytes_ + (goes_on ? 1 : 0) ||
        (has_stopped && progress.bytes != stop_at_)) {
        throw DamagedData("it says something that can't be true");
    }
    bytes_ = progress.bytes;
}

// There can be many files in an archive, but not without end. And ICE keeps what the worker says
// about some of them. A normal file needs less than 16 KB, so all of the others have to share the
// space for one answer.
void WorkerLine::check(const FileInside& file, std::size_t size)
{
    constexpr std::size_t normal = 16 * 1024;
    const std::size_t more = size - std::min(size, normal);
    if (files_left_ == 0 || more > bytes_left_) {
        throw DamagedData("it says far too much about the files in there");
    }
    --files_left_;
    bytes_left_ -= more;
    if (file.report && (has_details(*file.report) || !file.report->archive_problems.empty())) {
        throw DamagedData("it says something that nobody has asked for");
    }
}

WorkerAnswer WorkerLine::next_answer()
{
    try {
        const std::vector<std::uint8_t> message = pipe_->receive();
        WorkerAnswer answer = read_worker_answer(message);
        if (const auto* const progress = std::get_if<ReadSoFar>(&answer)) {
            check(*progress);
        } else if (const auto* const inside = std::get_if<FileInside>(&answer)) {
            check(*inside, message.size());
        } else if (const auto* const report = std::get_if<FileReport>(&answer);
                   report != nullptr && !looks_inside_ && has_details(*report)) {
            throw DamagedData("it says something that nobody has asked for");
        }
        return answer;
    } catch (const std::exception& error) {
        worker_->give_up(error);
    }
}

} // namespace ice::platform
