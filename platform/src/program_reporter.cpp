// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/program_reporter.h"

#include "accounts.h"
#include "ice/byte_io.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"
#include "ice/program_news.h"
#include "ice/running_programs.h"
#include "ice/windows_reports.h"
#include "pipe.h"
#include "program_pipe.h"
#include "report_session.h"
#include "unique_handle.h"

#include <windows.h>
// This one only works after windows.h.
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace ice::platform {
namespace {

using Message = std::vector<std::uint8_t>;

// ICE in the background needs one of them. When it starts again, the service can need a moment
// until it notices that the old one is gone.
constexpr int pipes_per_user = 2;

// Nobody has so many users on their PC, and every one of them needs a bit of memory.
constexpr std::size_t most_users = 16;

// So many bytes can wait for a user whose ICE is busy.
constexpr std::size_t most_waiting_bytes = 8 * 1024 * 1024;

constexpr DWORD size_of_buffer = 64 * 1024;

// After something has gone wrong, in milliseconds.
constexpr DWORD time_until_next_session = 1'000;
constexpr DWORD time_until_next_pipe = 10'000;

// The core of Windows has names of its own for the drives, such as \Device\HarddiskVolume3 for C:
std::u16string folder_of_windows()
{
    std::array<wchar_t, MAX_PATH> folder{};
    const UINT length = GetSystemWindowsDirectoryW(folder.data(), static_cast<UINT>(folder.size()));
    const std::wstring path(folder.data(), std::min<std::size_t>(length, folder.size() - 1));
    std::array<wchar_t, 1000> device{};
    if (path.size() < 3 || QueryDosDeviceW(path.substr(0, 2).c_str(), device.data(),
                                           static_cast<DWORD>(device.size())) == 0) {
        throw WindowsError("can't find the folder of Windows", GetLastError());
    }
    const std::wstring result = device.data() + path.substr(2);
    return {result.begin(), result.end()};
}

// What one listener hasn't got yet. Nobody ever waits until there is room in it: if somebody
// doesn't listen for a long time, they miss something, and get to know that.
class Mailbox {
public:
    void put(const std::shared_ptr<const Message>& message)
    {
        const std::scoped_lock lock(mutex_);
        if (bytes_ + message->size() > most_waiting_bytes) {
            has_lost_some_ = true;
            return;
        }
        bytes_ += message->size();
        messages_.push_back(message);
        SetEvent(something_new_.get());
    }

    // Waits for the next message. Gives nothing if somebody sets the event `stop`.
    [[nodiscard]] std::shared_ptr<const Message> take(HANDLE stop)
    {
        while (true) {
            if (std::shared_ptr<const Message> message = take_first()) {
                return message;
            }
            const std::array events{stop, something_new_.get()};
            if (WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE,
                                       INFINITE) != WAIT_OBJECT_0 + 1) {
                return nullptr;
            }
        }
    }

private:
    [[nodiscard]] std::shared_ptr<const Message> take_first()
    {
        const std::scoped_lock lock(mutex_);
        if (messages_.empty()) {
            return std::exchange(has_lost_some_, false)
                       ? std::make_shared<const Message>(to_bytes(NewsLost{}))
                       : nullptr;
        }
        std::shared_ptr<const Message> message = std::move(messages_.front());
        messages_.pop_front();
        bytes_ -= message->size();
        return message;
    }

    std::mutex mutex_;
    std::deque<std::shared_ptr<const Message>> messages_;
    std::size_t bytes_ = 0;
    bool has_lost_some_ = false;
    const UniqueHandle something_new_{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
};

class Reporter {
public:
    Reporter(const ReporterSettings& settings, HANDLE stop)
        : settings_(settings), stop_(stop), programs_(folder_of_windows())
    {
    }

    void run(const std::function<void()>& is_ready);

private:
    struct User {
        bool has_pipes = false;
        ULONGLONG next_try = 0;
        std::vector<Mailbox*> listeners;
    };

    void take(const ReportSession::Report& report) noexcept;
    void take_about_program(const ReportSession::Report& report);
    void tell_everybody(const ProgramNews& news);

    // These two need the lock.
    void tell(const RunningPrograms::News& news);
    void open_pipes(const std::string& id, User& user);

    [[nodiscard]] UniqueHandle new_pipe(const std::string& user, bool is_first) const;
    void serve(const std::string& user, UniqueHandle pipe);
    void serve_one_listener(const std::string& user, UniqueHandle pipe);

    // Tells the threads to stop. Without this, their destructors would wait forever.
    class EndAfterThis {
    public:
        explicit EndAfterThis(HANDLE event) noexcept : event_(event) {}
        ~EndAfterThis() { SetEvent(event_); }

        EndAfterThis(const EndAfterThis&) = delete;
        EndAfterThis& operator=(const EndAfterThis&) = delete;

    private:
        HANDLE event_;
    };

    const ReporterSettings& settings_;
    const HANDLE stop_;
    const UniqueHandle end_{CreateEventW(nullptr, TRUE, FALSE, nullptr)}; // for the threads

    std::mutex mutex_; // guards everything below
    RunningPrograms programs_;
    std::map<std::string, User> users_;
    std::vector<std::jthread> threads_;
};

void Reporter::run(const std::function<void()>& is_ready)
{
    const EndAfterThis end(end_.get());
    for (bool is_first = true;; is_first = false) {
        {
            const ReportSession session(
                settings_.name_of_session,
                [this](const ReportSession::Report& report) { take(report); });
            if (is_first) {
                is_ready();
            }
            const std::array events{stop_, session.has_ended()};
            if (WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE,
                                       INFINITE) == WAIT_OBJECT_0) {
                return;
            }
        }
        // Somebody has ended the session. The next one begins with a new list of all programs.
        tell_everybody(NewsLost{});
        {
            const std::scoped_lock lock(mutex_);
            programs_.forget_all();
        }
        if (WaitForSingleObject(stop_, time_until_next_session) == WAIT_OBJECT_0) {
            return;
        }
    }
}

// This is on the thread of the session. There, an exception would end the service.
void Reporter::take(const ReportSession::Report& report) noexcept
{
    try {
        if (report.kind == ReportSession::Report::Kind::lost) {
            tell_everybody(NewsLost{});
        } else {
            take_about_program(report);
        }
    } catch (const std::exception&) {
        // Either the report makes no sense, or there is no memory left for it.
        try {
            tell_everybody(NewsLost{});
        } catch (const std::exception&) {
            return; // it's still the same problem
        }
    }
}

void Reporter::take_about_program(const ReportSession::Report& report)
{
    using Kind = ReportSession::Report::Kind;
    const std::scoped_lock lock(mutex_);
    std::optional<RunningPrograms::News> news;
    switch (report.kind) {
    case Kind::program_was_running:
        programs_.was_running(read_process_report(report.contents));
        break;
    case Kind::code_was_loaded:
        news = programs_.had_loaded(read_load_report(report.contents));
        break;
    case Kind::program_started:
        programs_.has_started(read_process_report(report.contents), report.process, report.time);
        break;
    case Kind::code_loaded:
        news = programs_.has_loaded(read_load_report(report.contents));
        break;
    case Kind::program_ended:
        programs_.has_ended(read_process_report(report.contents));
        break;
    case Kind::lost:
        break;
    }
    if (news) {
        tell(*news);
    }
}

void Reporter::tell_everybody(const ProgramNews& news)
{
    const auto message = std::make_shared<const Message>(to_bytes(news));
    const std::scoped_lock lock(mutex_);
    for (const auto& [id, user] : users_) {
        for (Mailbox* const listener : user.listeners) {
            listener->put(message);
        }
    }
}

void Reporter::tell(const RunningPrograms::News& news)
{
    auto user = users_.find(news.user);
    if (user == users_.end()) {
        if (users_.size() >= most_users) {
            return;
        }
        user = users_.try_emplace(news.user).first;
    }
    if (!user->second.has_pipes) {
        open_pipes(user->first, user->second);
    }
    if (!user->second.listeners.empty()) {
        const auto message = std::make_shared<const Message>(to_bytes(news.news));
        for (Mailbox* const listener : user->second.listeners) {
            listener->put(message);
        }
    }
}

void Reporter::open_pipes(const std::string& id, User& user)
{
    if (GetTickCount64() < user.next_try) {
        return;
    }
    user.next_try = GetTickCount64() + time_until_next_pipe;
    UniqueHandle first = new_pipe(id, true);
    if (!first.valid()) {
        return; // some other program has taken the name
    }
    user.has_pipes = true;
    threads_.emplace_back([this, id](UniqueHandle pipe) { serve(id, std::move(pipe)); },
                          std::move(first));
    for (int i = 1; i < pipes_per_user; ++i) {
        threads_.emplace_back([this, id] { serve(id, new_pipe(id, false)); });
    }
}

// The pipe isn't valid if that doesn't work.
UniqueHandle Reporter::new_pipe(const std::string& user, bool is_first) const
{
    // This account can do everything, and the user can only read. The mark at the end keeps out
    // programs with fewer rights, such as the inside of a browser.
    const std::wstring me = id_of_this_user();
    const std::wstring rights =
        std::format(L"O:{0}D:P(A;;GA;;;{0})(A;;GR;;;{1})S:(ML;;NWNR;;;ME)", me, to_utf16(user));
    PSECURITY_DESCRIPTOR security = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(rights.c_str(), SDDL_REVISION_1,
                                                              &security, nullptr)) {
        return UniqueHandle(nullptr);
    }
    const std::unique_ptr<void, decltype(&LocalFree)> memory(security, LocalFree);
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), security, FALSE};
    return UniqueHandle(CreateNamedPipeW((settings_.name_of_pipes + to_utf16(user)).c_str(),
                                         PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED |
                                             (is_first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
                                         PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                                         pipes_per_user, size_of_buffer, 0, 0, &attributes));
}

// Every pipe has a thread. It tells one listener after the other what happens.
void Reporter::serve(const std::string& user, UniqueHandle first)
{
    std::optional<UniqueHandle> pipe(std::move(first));
    while (true) {
        try {
            if (pipe->valid()) {
                if (!wait_for_other_end(pipe->get(), end_.get())) {
                    return;
                }
                serve_one_listener(user, std::move(*pipe));
            } else if (WaitForSingleObject(end_.get(), time_until_next_pipe) == WAIT_OBJECT_0) {
                return;
            }
        } catch (const std::exception&) {
            // The listener is gone. Or there is no memory left, and then ICE notices that it
            // doesn't hear anything anymore.
            if (WaitForSingleObject(end_.get(), 0) == WAIT_OBJECT_0) {
                return;
            }
        }
        pipe.emplace(new_pipe(user, false));
    }
}

// Throws PipeClosed when the listener is gone.
void Reporter::serve_one_listener(const std::string& user, UniqueHandle pipe)
{
    // Nobody can miss anything between the list and the first news, because both need the lock.
    Mailbox mailbox;
    class Subscription {
    public:
        Subscription(Reporter& reporter, const std::string& id, Mailbox& box)
            : reporter_(reporter), id_(id), box_(box)
        {
            const std::scoped_lock lock(reporter_.mutex_);
            ByteWriter version;
            version.number32(version_of_news);
            box_.put(std::make_shared<const Message>(version.result()));
            for (const ProgramNews& program : reporter_.programs_.programs_of(id_)) {
                box_.put(std::make_shared<const Message>(to_bytes(program)));
            }
            reporter_.users_[id_].listeners.push_back(&box_);
        }
        ~Subscription()
        {
            const std::scoped_lock lock(reporter_.mutex_);
            std::erase(reporter_.users_[id_].listeners, &box_);
        }

        Subscription(const Subscription&) = delete;
        Subscription& operator=(const Subscription&) = delete;

    private:
        Reporter& reporter_;
        const std::string& id_;
        Mailbox& box_;
    };
    const Subscription subscription(*this, user, mailbox);

    Pipe listener(std::move(pipe), 0, std::make_shared<Patience>(end_.get()));
    while (const std::shared_ptr<const Message> message = mailbox.take(end_.get())) {
        listener.send(*message);
    }
}

} // namespace

std::wstring ReporterSettings::normal_name_of_pipes()
{
    return start_of_news_pipes;
}

void report_programs(const ReporterSettings& settings, void* stop,
                     const std::function<void()>& is_ready)
{
    Reporter(settings, stop).run(is_ready);
}

} // namespace ice::platform
