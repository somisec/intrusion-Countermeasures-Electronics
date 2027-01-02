// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/scan_service.h"

#include "file_inspector.h"
#include "ice/byte_io.h"
#include "ice/platform/windows_error.h"
#include "ice/script_text.h"
#include "pipe.h"
#include "unique_handle.h"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <exception>
#include <format>
#include <limits>
#include <list>
#include <string_view>
#include <thread>
#include <utility>

namespace ice::platform {
namespace {

using Clock = std::chrono::steady_clock;

// ICE writes the messages for the worker, so they can have any size.
constexpr std::size_t any_size = std::numeric_limits<std::uint32_t>::max();

// The rules can need a while for a larger file. ICE wants to close the file before that, so
// other programs can put a new one in its place.
constexpr std::uint64_t small_file = 1024 * 1024;

// ICE gives up on a worker that is quiet for too long.
constexpr auto time_between_messages = std::chrono::seconds(10);

UniqueHandle to_handle(std::uint64_t number)
{
    return UniqueHandle(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(number)));
}

void send(Pipe& pipe, const WorkerAnswer& answer)
{
    pipe.send(to_bytes(answer));
}

// Carries out the orders for one thread of ICE.
class OrderService {
public:
    OrderService(Pipe& pipe, const RuleEngine& rules) : pipe_(pipe), inspector_(rules) {}

    void carry_out(const ScanOrder& order)
    {
        if (order.file == 0) {
            send(pipe_, read_text(order));
            return;
        }
        const bool is_done = read_file(order);
        // From here on, this program doesn't have the file open anymore.
        if (!is_done) {
            send(pipe_, ReadSoFar{ReadSoFar::State::stopped, told_});
            return;
        }
        if (inspector_.bytes() > small_file) {
            send(pipe_, ReadSoFar{ReadSoFar::State::end_of_file, told_});
        }
        send(pipe_, inspector_.report());
    }

private:
    [[nodiscard]] FileReport read_text(const ScanOrder& order)
    {
        if (order.text_kind != TextKind::script) {
            inspector_.read_text(order.text);
            return inspector_.report();
        }
        inspector_.read_text(readable_script(
            {reinterpret_cast<const std::uint8_t*>(order.text.data()), order.text.size()}));
        FileReport report = inspector_.report();
        for (RuleInfo& rule : report.matches) {
            rule.verdict = rule.when_running.value_or(rule.verdict);
        }
        std::erase_if(report.matches,
                      [](const RuleInfo& rule) { return rule.verdict == Verdict::clean; });
        return report;
    }

    // Gives true if it doesn't need the file anymore.
    bool read_file(const ScanOrder& order)
    {
        const UniqueHandle file = to_handle(order.file);
        if (order.is_new) {
            inspector_.start(order.size, order.extension, order.look_inside);
            told_ = 0;
        }
        const std::uint64_t told_before = told_;
        const std::uint64_t bytes_before = inspector_.bytes();
        // ICE expects that this stops exactly where it should. But the last step in an archive can
        // go a bit too far, so that part doesn't count.
        const auto progress = [&] {
            return told_before + std::min(inspector_.bytes() - bytes_before, order.most_bytes);
        };
        Clock::time_point last_message = Clock::now();
        const bool is_done = inspector_.read(
            file.get(), order.most_bytes,
            {.on_progress =
                 [&] {
                     const Clock::time_point now = Clock::now();
                     if (now - last_message >= time_between_messages && progress() > told_) {
                         told_ = progress();
                         send(pipe_, ReadSoFar{ReadSoFar::State::still_reading, told_});
                         last_message = now;
                     }
                 },
             .on_file_inside =
                 [&](const FileInside& inside) {
                     send(pipe_, inside);
                     last_message = Clock::now();
                 }});
        told_ = progress();
        return is_done;
    }

    Pipe& pipe_;
    FileInspector inspector_;
    std::uint64_t told_ = 0; // what ICE knows about the progress with this file
};

// Carries out one order after another until ICE closes the pipe.
void serve_pipe(UniqueHandle handle, const RuleEngine& rules)
{
    try {
        Pipe pipe(std::move(handle), any_size);
        OrderService service(pipe, rules);
        while (true) {
            const ScanOrder order = read_scan_order(pipe.receive());
            try {
                service.carry_out(order);
            } catch (const WindowsError& error) {
                send(pipe, CantRead{error.code()});
            }
        }
    } catch (const std::exception&) {
        // Normally, ICE has closed the pipe because its thread has no more files. If there is
        // no memory left or something else is wrong, closing the pipe is the best way to say
        // so: ICE then tries again with a new worker.
    }
}

// Every thread of ICE has a pipe of its own, and one of these threads here.
class ServiceThread {
public:
    ServiceThread(UniqueHandle pipe, const RuleEngine& rules)
        : thread_(
              [this, &rules](UniqueHandle handle) {
                  serve_pipe(std::move(handle), rules);
                  has_ended_ = true;
              },
              std::move(pipe))
    {
    }

    [[nodiscard]] bool has_ended() const noexcept { return has_ended_; }

private:
    std::atomic<bool> has_ended_ = false;
    std::jthread thread_;
};

UniqueHandle handle_from_command_line()
{
    const std::wstring_view line = GetCommandLineW();
    const std::size_t blank = line.find_last_of(L' ');
    if (blank == std::wstring_view::npos) {
        return UniqueHandle(nullptr);
    }
    return to_handle(std::wcstoull(line.data() + blank, nullptr, 10));
}

WorkerReady get_ready(const WorkerSetup& setup, const LoadRules& load_rules, LoadedRules& rules)
{
    WorkerReady ready;
    if (setup.version != ICE_VERSION) {
        ready.problem = std::format("ice-worker.exe belongs to version {} of ICE, and not to {}. "
                                    "All programs of ICE have to come from the same download",
                                    ICE_VERSION, setup.version);
        return ready;
    }
    try {
        rules = load_rules(setup);
    } catch (const std::exception& error) {
        ready.problem = error.what();
        return ready;
    }
    ready.rule_count.resize(setup.rule_files.size());
    for (const RuleInfo& rule : rules.engine->rules()) {
        if (rule.file >= rules.builtin_files) {
            ++ready.rule_count.at(rule.file - rules.builtin_files);
        }
    }
    return ready;
}

} // namespace

int serve_scans(const LoadRules& load_rules)
{
    // Windows would like to show a window when a program breaks, and to write a report about
    // it. Here, ICE takes care of that.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    // Outside of the block below, because at the end, nobody should wait for the threads.
    LoadedRules rules;
    std::list<ServiceThread> threads;
    try {
        Pipe main_pipe(handle_from_command_line(), any_size);
        const WorkerReady ready =
            get_ready(read_worker_setup(main_pipe.receive()), load_rules, rules);
        main_pipe.send(to_bytes(ready));
        if (!ready.problem.empty()) {
            return 1;
        }
        while (true) {
            const std::uint64_t pipe = ByteReader(main_pipe.receive()).number64();
            threads.remove_if([](const ServiceThread& thread) { return thread.has_ended(); });
            threads.emplace_back(to_handle(pipe), *rules.engine);
        }
    } catch (const std::exception&) {
        // ICE has closed the pipe, and that's the end. Some threads may still be at work on a
        // file, and nobody wants to know about it anymore.
        TerminateProcess(GetCurrentProcess(), 0);
    }
    return 0;
}

} // namespace ice::platform
