// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/live_scan.h"

#include "folder_contents.h"
#include "folder_watch.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"
#include "unique_handle.h"

#include <windows.h>

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <exception>
#include <format>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <utility>

namespace ice::platform {
namespace {

using Clock = ChangedFiles::Clock;

// About how many bytes the changes in a folder can need while they wait for the thread
// that scans. It's only this much if a single file keeps that thread busy for very long.
constexpr std::size_t most_memory_for_news = 4 * 1024 * 1024;

// The times on a USB stick can be two seconds wrong, so ICE looks a bit further back.
// Windows counts in steps of 100 nanoseconds.
constexpr std::uint64_t safety_margin = 3 * 10'000'000;

// Nobody waits for the end of a search, so it takes breaks and lets other programs work.
constexpr Clock::duration time_until_break = std::chrono::milliseconds(50);

// Some programs still use short names from the old days, such as SETUPF~1.EXE. Windows
// then reports a change under that name, but the user should get to see the real one.
std::filesystem::path real_name(const std::filesystem::path& path)
{
    if (path.native().find(L'~') == std::wstring::npos) {
        return path;
    }
    // The first call only asks how long the name is.
    const DWORD size = GetLongPathNameW(path.c_str(), nullptr, 0);
    std::wstring name(size, L'\0');
    const DWORD length = GetLongPathNameW(path.c_str(), name.data(), size);
    if (length == 0 || length >= size) {
        return path;
    }
    name.resize(length);
    return name;
}

ScanResult error_result(std::string message)
{
    ScanResult result;
    result.add({Verdict::error, "file reader", std::move(message)});
    return result;
}

} // namespace

// Every folder has a thread that only collects what changes there. It has to be quick,
// because Windows doesn't remember much. One more thread does the real work.
class LiveScan::Worker {
public:
    Worker(const std::vector<std::filesystem::path>& folders, const Knowledge& knowledge,
           OnResult on_result, OnProblem on_problem, const Settings& settings);

private:
    struct Folder {
        std::unique_ptr<FolderWatch> watch;
        FolderWatch::News news; // from its own thread to the one that scans
        std::size_t memory_for_news = 0;

        // If some changes got lost, this is when they happened at the earliest. ICE then
        // looks through the whole folder. Only the thread that scans uses these three.
        std::optional<std::uint64_t> lost_after;
        bool searching = false;
        Clock::time_point next_search = Clock::time_point::min();
    };

    // Goes through a folder and everything in it, step by step.
    struct Search {
        // Files that were checked after this don't need it again.
        Clock::time_point since;
        // After lost changes, only files that changed later than this matter.
        std::uint64_t changed_after = 0;
        Folder* lost_in = nullptr;
        Clock::time_point started;

        std::vector<FolderContents::Item> folders; // not opened yet
        std::vector<FolderContents::Item> files;   // not checked yet
    };

    // Tells the threads to stop. Without this, their destructors would wait forever.
    class StopAtTheEnd {
    public:
        explicit StopAtTheEnd(Worker& worker) noexcept : worker_(worker) {}
        ~StopAtTheEnd() { worker_.stop(); }

        StopAtTheEnd(const StopAtTheEnd&) = delete;
        StopAtTheEnd& operator=(const StopAtTheEnd&) = delete;

    private:
        Worker& worker_;
    };

    void stop() noexcept;
    void collect_changes(Folder& folder);
    void check_changes();

    [[nodiscard]] bool take_news(bool busy);
    void wait_for_news(std::unique_lock<std::mutex>& lock);
    [[nodiscard]] std::optional<Clock::time_point> next_time() const;

    [[nodiscard]] bool check_next_file();
    [[nodiscard]] bool search_a_bit();
    void search_for_lost_changes();
    void do_a_step(Search& search);
    void open(const FolderContents::Item& folder, Search& search);
    void scan(const std::filesystem::path& path, std::uint64_t size);

    void report(const std::filesystem::path& path, const ScanResult& result);
    void report_problem(const std::string& message);

    const Knowledge& knowledge_;
    const Settings settings_;
    std::mutex one_at_a_time_; // guards these two functions
    const OnResult on_result_;
    const OnProblem on_problem_;
    std::string last_problem_;

    // What the threads share. Nobody holds this lock for long, so the threads that
    // collect changes hardly ever have to wait.
    std::mutex mutex_;
    std::condition_variable something_new_;
    std::vector<Folder> folders_;
    bool has_news_ = false;
    bool stop_ = false;
    UniqueHandle stop_event_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};

    // Only the thread that scans uses these.
    ChangedFiles changed_;
    std::deque<Search> searches_;
    Clock::duration time_since_break_{0};
    Clock::time_point end_of_break_ = Clock::time_point::min();
    std::optional<FileScanner> scanner_;
    Clock::time_point last_scan_;

    // C++ cleans up in reverse order, so these two have to come last.
    std::vector<std::jthread> threads_;
    const StopAtTheEnd stop_at_the_end_{*this};
};

LiveScan::Worker::Worker(const std::vector<std::filesystem::path>& folders,
                         const Knowledge& knowledge, OnResult on_result, OnProblem on_problem,
                         const Settings& settings)
    : knowledge_(knowledge), settings_(settings), on_result_(std::move(on_result)),
      on_problem_(std::move(on_problem)), changed_(settings.files)
{
    for (const std::filesystem::path& path : folders) {
        try {
            auto watch = std::make_unique<FolderWatch>(path, settings.buffer_size);
            folders_.emplace_back().watch = std::move(watch);
        } catch (const WindowsError& error) {
            report_problem(error.what());
        }
    }
    if (folders_.empty()) {
        throw std::runtime_error("there is no folder that ICE can watch");
    }
    for (Folder& folder : folders_) {
        threads_.emplace_back([this, &folder] { collect_changes(folder); });
    }
    threads_.emplace_back([this] { check_changes(); });
}

void LiveScan::Worker::stop() noexcept
{
    {
        const std::scoped_lock lock(mutex_);
        stop_ = true;
    }
    something_new_.notify_all();
    SetEvent(stop_event_.get());
}

// The thread of a folder runs this.
void LiveScan::Worker::collect_changes(Folder& folder)
{
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    try {
        while (std::optional<FolderWatch::News> news = folder.watch->wait(stop_event_.get())) {
            if (news->empty()) {
                continue; // something disappeared, and that's fine
            }
            std::size_t memory = 0;
            for (const FolderWatch::Change& change : news->changes) {
                memory += ChangedFiles::memory_for(change.path);
            }
            const std::scoped_lock lock(mutex_);
            if (!has_news_) {
                has_news_ = true;
                something_new_.notify_all();
            }
            if (folder.news.empty()) {
                folder.news = std::move(*news);
                folder.memory_for_news = memory;
            } else if (folder.memory_for_news + memory > most_memory_for_news) {
                folder.news.lost_some = true;
            } else {
                folder.news.add(std::move(*news));
                folder.memory_for_news += memory;
            }
        }
    } catch (const std::exception& error) {
        report_problem(error.what());
    }
}

// The thread that scans runs this. It has a normal priority on purpose. With a low one,
// any program that keeps the processor busy could stop it for minutes, and malware would
// do that. docs/background.md has the numbers.
void LiveScan::Worker::check_changes()
{
    bool busy = false;
    while (true) {
        try {
            if (!take_news(busy)) {
                return;
            }
            // Both of them take a turn, so neither can hold up the other one.
            const bool checked = check_next_file();
            const bool searched = search_a_bit();
            busy = checked || searched;
        } catch (const std::exception& error) {
            // Most likely, there is no memory left. That can be better in a moment.
            report_problem(error.what());
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}

// Takes over what the other threads have collected. If there is nothing else to do, it
// sleeps until something happens. Gives false when it's time to stop.
bool LiveScan::Worker::take_news(bool busy)
{
    if (!busy && scanner_ && Clock::now() >= last_scan_ + settings_.stay_ready_for) {
        scanner_.reset();
    }

    std::vector<FolderWatch::News> news;
    {
        std::unique_lock lock(mutex_);
        if (!busy) {
            wait_for_news(lock);
        }
        if (stop_) {
            return false;
        }
        if (!has_news_) {
            return true;
        }
        has_news_ = false;
        for (Folder& folder : folders_) {
            news.push_back(std::exchange(folder.news, {}));
        }
    }

    const Clock::time_point now = Clock::now();
    for (std::size_t i = 0; i < folders_.size(); ++i) {
        bool lost_some = news[i].lost_some;
        for (const FolderWatch::Change& change : news[i].changes) {
            if (!changed_.add(change.path, change.appeared, now)) {
                lost_some = true;
            }
        }
        Folder& folder = folders_[i];
        if (lost_some && !folder.lost_after) {
            folder.lost_after = news[i].after;
            // Often there is more to come, for example while an archive is unpacked.
            folder.next_search = std::max(folder.next_search, now + 2 * settings_.files.quiet_time);
        }
    }
    return true;
}

void LiveScan::Worker::wait_for_news(std::unique_lock<std::mutex>& lock)
{
    const auto something_new = [this] { return has_news_ || stop_; };
    if (const std::optional<Clock::time_point> time = next_time()) {
        something_new_.wait_until(lock, *time, something_new);
    } else {
        something_new_.wait(lock, something_new);
    }
    if (has_news_) {
        something_new_.wait_for(lock, settings_.collect_for, [this] { return stop_; });
    }
}

// When there will be something to do, even if nothing happens until then.
std::optional<Clock::time_point> LiveScan::Worker::next_time() const
{
    std::optional<Clock::time_point> next = changed_.next_time();
    const auto consider = [&next](Clock::time_point time) {
        next = std::min(next.value_or(time), time);
    };
    for (const Folder& folder : folders_) {
        if (folder.lost_after && !folder.searching) {
            consider(folder.next_search);
        }
    }
    if (!searches_.empty()) {
        consider(end_of_break_);
    }
    if (scanner_) {
        consider(last_scan_ + settings_.stay_ready_for);
    }
    return next;
}

bool LiveScan::Worker::check_next_file()
{
    const std::optional<ChangedFiles::Item> item = changed_.next(Clock::now());
    if (!item) {
        return false;
    }
    const PathInfo info = look_at(item->path);
    if (info.kind == PathInfo::Kind::file) {
        scan(item->path, info.size);
    } else if (info.kind == PathInfo::Kind::folder) {
        if (item->appeared) {
            // Windows doesn't say what is in it.
            Search search;
            search.since = *item->appeared;
            search.folders.push_back({item->path});
            searches_.push_back(std::move(search));
        } else {
            changed_.not_checked(item->path); // the files in it have their own turns
        }
    }
    return true;
}

// Gives false if there is nothing to search, or if it's time for a break.
bool LiveScan::Worker::search_a_bit()
{
    search_for_lost_changes();
    const Clock::time_point start = Clock::now();
    if (searches_.empty() || start < end_of_break_) {
        return false;
    }

    // Every search does one step, and then it's the turn of the next one. So a huge search
    // doesn't hold up the others.
    Search& search = searches_.front();
    if (search.folders.empty() && search.files.empty()) {
        if (search.lost_in != nullptr) {
            search.lost_in->searching = false;
            search.lost_in->next_search =
                start + std::max<Clock::duration>(settings_.shortest_pause,
                                                  settings_.pause_per_search_time *
                                                      (start - search.started));
        }
    } else {
        do_a_step(search);
        searches_.push_back(std::move(search));
    }
    searches_.pop_front();

    // Half of the time belongs to other programs.
    const Clock::time_point end = Clock::now();
    time_since_break_ += end - start;
    if (time_since_break_ >= time_until_break) {
        end_of_break_ = end + std::exchange(time_since_break_, Clock::duration(0));
    }
    return true;
}

// Checks one file or opens one folder.
void LiveScan::Worker::do_a_step(Search& search)
{
    if (!search.files.empty()) {
        const FolderContents::Item file = std::move(search.files.back());
        search.files.pop_back();
        if (changed_.found(file.path, search.since, Clock::now())) {
            scan(file.path, file.size);
        }
    } else {
        const FolderContents::Item folder = std::move(search.folders.back());
        search.folders.pop_back();
        open(folder, search);
    }
}

void LiveScan::Worker::search_for_lost_changes()
{
    const Clock::time_point now = Clock::now();
    for (Folder& folder : folders_) {
        if (!folder.lost_after || folder.searching || now < folder.next_search) {
            continue;
        }
        Search search;
        search.since = now;
        search.changed_after = *folder.lost_after - std::min(*folder.lost_after, safety_margin);
        search.lost_in = &folder;
        search.started = now;
        search.folders.push_back({folder.watch->folder()});
        searches_.push_back(std::move(search));
        folder.lost_after.reset();
        folder.searching = true;
    }
}

void LiveScan::Worker::open(const FolderContents::Item& folder, Search& search)
{
    FolderContents contents = read_folder(folder.path);
    if (!contents.problem.empty() && look_at(folder.path).kind == PathInfo::Kind::folder) {
        report(folder.path, error_result(std::move(contents.problem)));
    }

    // If a folder came here from another place, then so did everything in it.
    const Clock::time_point now = Clock::now();
    for (FolderContents::Item& item : contents.folders) {
        item.changed = std::max(item.changed, folder.changed);
        if (search.lost_in != nullptr || changed_.found(item.path, search.since, now)) {
            search.folders.push_back(std::move(item));
        }
    }
    for (FolderContents::Item& item : contents.files) {
        if (std::max(item.changed, folder.changed) >= search.changed_after) {
            search.files.push_back(std::move(item));
        }
    }
}

void LiveScan::Worker::scan(const std::filesystem::path& path, std::uint64_t size)
{
    if (size > settings_.largest_file) {
        report(path,
               error_result(std::format("{} is over {} MB, so only a full scan checks it",
                                        to_display(path), settings_.largest_file / (1024 * 1024))));
        return;
    }

    if (!scanner_) {
        scanner_.emplace(knowledge_);
    }
    const ScanResult result = scanner_->scan(path, settings_.largest_file);
    last_scan_ = Clock::now();
    if (result.verdict() == Verdict::error && !result.sha256()) {
        // It couldn't be read. Many files only exist for a moment. Others are in use,
        // and most programs don't need that for long. If another antivirus blocks the
        // file, there is a verdict, and trying again would only wake that program up.
        if (look_at(path).kind != PathInfo::Kind::file || changed_.try_again(path, last_scan_)) {
            return;
        }
    }
    report(path, result);
}

void LiveScan::Worker::report(const std::filesystem::path& path, const ScanResult& result)
{
    const std::scoped_lock lock(one_at_a_time_);
    on_result_(real_name(path), result);
}

// If the same thing goes wrong again and again, the user only hears about it once.
void LiveScan::Worker::report_problem(const std::string& message)
{
    const std::scoped_lock lock(one_at_a_time_);
    if (message != last_problem_) {
        last_problem_ = message;
        on_problem_(message);
    }
}

LiveScan::LiveScan(const std::vector<std::filesystem::path>& folders, const Knowledge& knowledge,
                   OnResult on_result, OnProblem on_problem, const Settings& settings)
    : worker_(std::make_unique<Worker>(folders, knowledge, std::move(on_result),
                                       std::move(on_problem), settings))
{
}

LiveScan::~LiveScan() = default;

} // namespace ice::platform
