// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/program_watch.h"

#include "accounts.h"
#include "drive_names.h"
#include "file_state.h"
#include "ice/byte_io.h"
#include "ice/checked_files.h"
#include "ice/platform/background.h"
#include "ice/platform/checked_files_store.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/program_check.h"
#include "ice/platform/signature.h"
#include "ice/platform/startup.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"
#include "ice/program_news.h"
#include "ice/started_program.h"
#include "news_listener.h"
#include "pipe.h"
#include "program_pipe.h"
#include "running_program.h"
#include "unique_handle.h"

#include <windows.h>

#include <algorithm>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <format>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace ice::platform {
namespace {

// So many files can wait for their turn. If there are more, the libraries have to wait until a
// program loads them again.
constexpr std::size_t most_waiting_files = 5'000;

// A compiler starts hundreds of times in a minute, always from the same file. For so long, ICE
// doesn't even ask whether somebody has changed the file, in milliseconds.
constexpr ULONGLONG time_until_next_look = 10'000;
constexpr ULONGLONG time_until_next_look_at_library = 60'000;

// What ICE remembers about files in its memory. After that many, it starts again from nothing.
constexpr std::size_t most_remembered_files = 50'000;

// If the service doesn't answer for so many tries in a row, something is wrong with it.
constexpr int many_tries = 12;

std::wstring to_wide(const std::u16string& text)
{
    return {text.begin(), text.end()};
}

std::string in_one_line(std::wstring text)
{
    for (wchar_t& letter : text) {
        letter = letter < L' ' ? L' ' : letter;
    }
    return to_safe_utf8(std::move(text));
}

// The memory only fits to these rules, and to this version of ICE.
CheckedFiles::CheckedWith checked_with(const WorkerSettings& settings, const Knowledge& knowledge)
{
    ByteWriter rules;
    rules.bytes(hash_bytes(to_bytes(settings.to_setup())));
    rules.bytes(hash_file(settings.program));
    rules.bytes(hash_file(path_of_this_program()));
    ByteWriter lists;
    for (const HashList& list : knowledge.malware) {
        lists.bytes(hash_bytes(list.bytes()));
    }
    return {hash_bytes(rules.result()), hash_bytes(lists.result())};
}

} // namespace

std::wstring ProgramWatch::Settings::name_for_this_user()
{
    return start_of_news_pipes + id_of_this_user();
}

// One thread listens to the service and looks at the commands, because that has to be fast. The
// other one checks files, and that can take a while.
class ProgramWatch::Watcher {
public:
    Watcher(const Knowledge& knowledge, const TrustedFiles& trusted, ScanWorkers& workers,
            OnProgram on_program, OnFile on_file, OnProblem on_problem, const Settings& settings);

private:
    // A file that programs have started from. Without programs, it's a library.
    struct File {
        std::filesystem::path path;
        std::vector<ProgramStarted> programs;
    };

    // Tells the threads to stop. Without this, their destructors would wait forever.
    class StopAtTheEnd {
    public:
        explicit StopAtTheEnd(Watcher& watcher) noexcept : watcher_(watcher) {}
        ~StopAtTheEnd()
        {
            SetEvent(watcher_.stop_.get());
            const std::scoped_lock lock(watcher_.mutex_);
            watcher_.has_new_file_.notify_all();
        }

        StopAtTheEnd(const StopAtTheEnd&) = delete;
        StopAtTheEnd& operator=(const StopAtTheEnd&) = delete;

    private:
        Watcher& watcher_;
    };

    [[nodiscard]] bool should_stop() const { return WaitForSingleObject(stop_.get(), 0) == 0; }

    // The first thread.
    void listen();
    void report_missing_service();
    void take(const ProgramNews& news);
    void look_at(const ProgramStarted& program);
    void report(const ProgramStarted& program, const StartedProgram& start,
                const std::vector<RuleInfo>& attacks);
    void add_file(std::filesystem::path path, const ProgramStarted* program);
    [[nodiscard]] bool had_a_look(const std::filesystem::path& path, bool is_program) const;

    // The second thread.
    void check_files();
    [[nodiscard]] std::optional<File> next_file();
    void rest();
    void check(const File& file);
    [[nodiscard]] FileScanner& scanner_for(const std::filesystem::path& path, bool may_remember);
    void end_programs(const File& file, ScanResult& result);

    [[nodiscard]] bool is_trusted(const Sha256Digest& hash) const;
    void report_problem(const std::string& message);

    const Knowledge& knowledge_;
    const TrustedFiles& trusted_;
    ScanWorkers& workers_;
    const Settings settings_;

    std::mutex one_at_a_time_; // guards these three functions
    const OnProgram on_program_;
    const OnFile on_file_;
    const OnProblem on_problem_;
    std::string last_problem_;

    DriveNames drives_; // only for the first thread

    std::mutex mutex_; // guards the files that wait for the second thread
    std::condition_variable has_new_file_;
    std::deque<File> programs_;
    std::deque<File> libraries_;
    std::map<std::filesystem::path, ULONGLONG> last_looks_; // at files with nothing new

    // Only for the second thread.
    std::set<FileMark> checked_; // in this state, there is nothing new to say about them
    std::optional<CheckedFilesStore> store_;
    std::optional<CheckedFiles> remembered_;
    std::map<std::filesystem::path, bool> built_in_drives_;
    std::optional<FileScanner> scanner_;
    std::optional<FileScanner> forgetful_scanner_;

    const UniqueHandle stop_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};

    // C++ cleans up in reverse order, so these two have to come last.
    std::vector<std::jthread> threads_;
    const StopAtTheEnd stop_at_the_end_{*this};
};

ProgramWatch::Watcher::Watcher(const Knowledge& knowledge, const TrustedFiles& trusted,
                               ScanWorkers& workers, OnProgram on_program, OnFile on_file,
                               OnProblem on_problem, const Settings& settings)
    : knowledge_(knowledge), trusted_(trusted), workers_(workers), settings_(settings),
      on_program_(std::move(on_program)), on_file_(std::move(on_file)),
      on_problem_(std::move(on_problem))
{
    threads_.emplace_back([this] { listen(); });
    threads_.emplace_back([this] { check_files(); });
}

void ProgramWatch::Watcher::listen()
{
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    int tries = 0;
    while (!should_stop()) {
        try {
            const std::wstring owner = settings_.owner_of_pipe.empty()
                                           ? id_of_account(account_of_service)
                                           : settings_.owner_of_pipe;
            if (std::optional<NewsListener> listener =
                    NewsListener::open(settings_.name_of_pipe, owner, stop_.get())) {
                tries = 0;
                while (true) {
                    take(listener->next());
                }
            }
            if (++tries == many_tries) {
                report_missing_service();
            }
        } catch (const PipeClosed&) {
            tries = 0; // somebody has stopped the service, or Windows starts it again
        } catch (const PipeSilent&) {
            return; // it's time to stop
        } catch (const std::exception& error) {
            report_problem(error.what());
        }
        WaitForSingleObject(stop_.get(), static_cast<DWORD>(settings_.time_between_tries.count()));
    }
}

// Most people don't have the service, and that's fine.
void ProgramWatch::Watcher::report_missing_service()
{
    const ProgramCheck check = look_at_program_check(path_of_this_program().parent_path());
    if (check.is_on && !check.is_running && check.error != 0) {
        report_problem(WindowsError("The part of ICE that hears about programs has stopped. To "
                                    "repair that, use: ice programs on. The reason",
                                    check.error)
                           .what());
    } else if (check.is_on) {
        report_problem("The part of ICE that hears about programs doesn't answer. To repair that, "
                       "use: ice programs on");
    }
}

void ProgramWatch::Watcher::take(const ProgramNews& news)
{
    if (const auto* const program = std::get_if<ProgramStarted>(&news)) {
        look_at(*program);
    } else if (const auto* const code = std::get_if<CodeLoaded>(&news)) {
        add_file(drives_.path_of(to_wide(code->file)), nullptr);
    } else {
        report_problem("So much was going on that ICE didn't hear about every program");
    }
}

void ProgramWatch::Watcher::look_at(const ProgramStarted& program)
{
    const std::filesystem::path file = drives_.path_of(to_wide(program.file));
    std::wstring command = to_wide(program.command);
    if (program.is_cut) {
        // The program knows the rest. But it can also write something else there, so the start has
        // to be the same.
        const std::optional<RunningProgram> running = RunningProgram::find(program);
        std::wstring all = running ? running->command() : std::wstring();
        if (all.starts_with(command)) {
            command = std::move(all);
        }
    }

    // When Windows asks the user for the rights of an administrator, a service of Windows starts
    // the program, and says who wanted that.
    const std::filesystem::path parent = drives_.path_of(to_wide(program.parent_file));
    const std::filesystem::path real_parent =
        program.real_parent_file.empty() ? parent
                                         : drives_.path_of(to_wide(program.real_parent_file));
    const bool is_service = is_kept_by_windows(real_parent) &&
                            CompareStringOrdinal(real_parent.filename().c_str(), -1, L"svchost.exe",
                                                 -1, TRUE) == CSTR_EQUAL;
    const std::filesystem::path& who = is_service ? parent : real_parent;

    const StartedProgram start{.file = to_utf8(file.native()),
                               .command = to_utf8(command),
                               .parent = program.parent_file.empty() ? "" : to_utf8(who.native())};
    if (const std::vector<RuleInfo> attacks = attacks_in(start); !attacks.empty()) {
        report(program, start, attacks);
    }
    add_file(file, &program);
}

void ProgramWatch::Watcher::report(const ProgramStarted& program, const StartedProgram& start,
                                   const std::vector<RuleInfo>& attacks)
{
    const Sha256Digest hash = hash_bytes(
        {reinterpret_cast<const std::uint8_t*>(start.command.data()), start.command.size()});
    FoundProgram found;
    found.result = judge(hash, attacks, {}, knowledge_);
    if (found.result.verdict() == Verdict::clean || is_trusted(hash)) {
        return;
    }
    if (found.result.verdict() == Verdict::malicious) {
        using End = RunningProgram::End;
        const std::optional<RunningProgram> running = RunningProgram::find(program);
        const End end = running ? running->end() : End::was_over;
        found.state = end == End::done       ? FoundProgram::State::was_ended
                      : end == End::was_over ? FoundProgram::State::was_over
                                             : FoundProgram::State::out_of_reach;
    }
    found.name = to_display(std::filesystem::path(to_utf16(start.file)).filename());
    found.command = in_one_line(to_utf16(start.command));
    found.started_by =
        start.parent.empty() ? "" : to_display(std::filesystem::path(to_utf16(start.parent)));
    found.to_trust = hash;
    const std::scoped_lock lock(one_at_a_time_);
    on_program_(found);
}

// Without a program, it's a library.
void ProgramWatch::Watcher::add_file(std::filesystem::path path, const ProgramStarted* program)
{
    const std::scoped_lock lock(mutex_);
    if (had_a_look(path, program != nullptr)) {
        return;
    }
    std::deque<File>& files = program != nullptr ? programs_ : libraries_;
    const auto waiting = std::ranges::find(files, path, &File::path);
    if (waiting == files.end()) {
        if (programs_.size() + libraries_.size() >= most_waiting_files) {
            if (program == nullptr || libraries_.empty()) {
                return;
            }
            libraries_.pop_back();
        }
        files.push_back({.path = std::move(path), .programs = {}});
        if (program != nullptr) {
            files.back().programs.push_back(*program);
        }
        has_new_file_.notify_one();
    } else if (program != nullptr) {
        waiting->programs.push_back(*program);
    }
}

// Whether ICE has checked this file a moment ago, and there was nothing new. This needs the lock.
bool ProgramWatch::Watcher::had_a_look(const std::filesystem::path& path, bool is_program) const
{
    const auto last = last_looks_.find(path);
    return last != last_looks_.end() &&
           GetTickCount64() - last->second <
               (is_program ? time_until_next_look : time_until_next_look_at_library);
}

void ProgramWatch::Watcher::check_files()
{
    if (!settings_.memory.empty()) {
        try {
            store_.emplace(settings_.memory, checked_with(workers_.settings(), knowledge_));
            remembered_.emplace(store_->load());
        } catch (const std::exception& error) {
            remembered_.reset(); // ICE also works without it
            report_problem(error.what());
        }
    }
    while (const std::optional<File> file = next_file()) {
        try {
            check(*file);
        } catch (const std::exception& error) {
            report_problem(error.what());
        }
    }
    rest();
}

// The programs come first. Gives nothing when it's time to stop.
std::optional<ProgramWatch::Watcher::File> ProgramWatch::Watcher::next_file()
{
    const auto has_something = [this] {
        return should_stop() || !programs_.empty() || !libraries_.empty();
    };
    std::unique_lock lock(mutex_);
    if (!has_new_file_.wait_for(lock, settings_.stay_ready_for, has_something)) {
        lock.unlock();
        rest();
        lock.lock();
        has_new_file_.wait(lock, has_something);
    }
    if (should_stop()) {
        return std::nullopt;
    }
    std::deque<File>& files = programs_.empty() ? libraries_ : programs_;
    std::optional<File> file(std::move(files.front()));
    files.pop_front();
    return file;
}

// Gives back the memory of the worker, and writes down what ICE knows about files.
void ProgramWatch::Watcher::rest()
{
    scanner_.reset();
    forgetful_scanner_.reset();
    if (remembered_ && remembered_->has_changed()) {
        try {
            store_->save(*remembered_);
        } catch (const std::exception& error) {
            report_problem(error.what());
        }
    }
}

void ProgramWatch::Watcher::check(const File& file)
{
    const auto remember_this_look = [this, &file] {
        const std::scoped_lock lock(mutex_);
        if (last_looks_.size() >= most_remembered_files) {
            last_looks_.clear();
        }
        last_looks_[file.path] = GetTickCount64();
    };
    {
        // It can have been in both lists, or it came again while ICE was busy with it.
        const std::scoped_lock lock(mutex_);
        if (had_a_look(file.path, !file.programs.empty())) {
            return;
        }
    }
    const std::optional<FileMark> mark = mark_of(file.path);
    if (mark && checked_.contains(*mark)) {
        remember_this_look();
        return;
    }
    const std::string fake_name = file.programs.empty() ? "" : fake_name_of(file.path);
    ScanResult result = scanner_for(file.path, fake_name.empty()).scan(file.path);
    if (!fake_name.empty() && result.sha256() && result.dismissed_because().empty() &&
        !signature_of(file.path, *result.sha256()).is_windows) {
        result.add({Verdict::suspicious, "name", fake_name});
    }
    const bool is_malicious = result.verdict() == Verdict::malicious;
    if (is_malicious && result.sha256() && !is_trusted(*result.sha256())) {
        end_programs(file, result);
    } else if (result.verdict() != Verdict::error) {
        if (mark) {
            if (checked_.size() >= most_remembered_files) {
                checked_.clear();
            }
            checked_.insert(*mark);
        }
        remember_this_look();
    }
    const std::scoped_lock lock(one_at_a_time_);
    on_file_(file.path, result);
}

// ICE can only rely on its memory if nobody else can change the drive in the meantime.
FileScanner& ProgramWatch::Watcher::scanner_for(const std::filesystem::path& path,
                                                bool may_remember)
{
    if (remembered_ && may_remember) {
        const auto [drive, is_new] = built_in_drives_.try_emplace(path.root_path(), false);
        if (is_new) {
            drive->second = is_on_built_in_drive(path);
        }
        if (drive->second) {
            if (!scanner_) {
                scanner_.emplace(knowledge_, workers_, &*remembered_);
            }
            return *scanner_;
        }
    }
    if (!forgetful_scanner_) {
        forgetful_scanner_.emplace(knowledge_, workers_);
    }
    return *forgetful_scanner_;
}

void ProgramWatch::Watcher::end_programs(const File& file, ScanResult& result)
{
    std::size_t ended = 0;
    std::size_t out_of_reach = 0;
    for (const ProgramStarted& program : file.programs) {
        if (const std::optional<RunningProgram> running = RunningProgram::find(program)) {
            const RunningProgram::End end = running->end();
            ended += end == RunningProgram::End::done ? 1 : 0;
            out_of_reach += end == RunningProgram::End::not_allowed ? 1 : 0;
        }
    }
    if (ended > 0) {
        result.add({Verdict::malicious, "program", "it was running, so ICE has ended it"});
    }
    if (out_of_reach > 0) {
        result.add({Verdict::malicious, "program",
                    "it's running with the rights of an administrator, so ICE can't end it"});
    }
}

bool ProgramWatch::Watcher::is_trusted(const Sha256Digest& hash) const
{
    try {
        return trusted_.read().contains(hash);
    } catch (const std::exception&) {
        return false; // the list is damaged
    }
}

// If the same thing goes wrong again and again, the user only hears about it once.
void ProgramWatch::Watcher::report_problem(const std::string& message)
{
    const std::scoped_lock lock(one_at_a_time_);
    if (message != last_problem_) {
        last_problem_ = message;
        on_problem_(message);
    }
}

ProgramWatch::ProgramWatch(const Knowledge& knowledge, const TrustedFiles& trusted,
                           ScanWorkers& workers, OnProgram on_program, OnFile on_file,
                           OnProblem on_problem, const Settings& settings)
    : watcher_(std::make_unique<Watcher>(knowledge, trusted, workers, std::move(on_program),
                                         std::move(on_file), std::move(on_problem), settings))
{
}

ProgramWatch::~ProgramWatch() = default;

} // namespace ice::platform
