// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/scan_messages.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <vector>

namespace ice::platform {

class LockedProcess;
class OpenFile;
class Patience;
class Pipe;

// ice-worker.exe looks into files, because nobody can trust what is in them. This is the side
// of ICE: it starts the worker, gives it one open file after another, and gets the answers.

// There is no way to look into files, for example because ice-worker.exe is missing or because
// of a mistake in a rule. what() is ready to show to the user.
class NoWorker : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// The worker has ended in the middle of its work, doesn't answer anymore, or says something
// that makes no sense. That can be the fault of the file.
class WorkerLost : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct WorkerSettings {
    // Normally, this is ice-worker.exe in the folder of the current program.
    std::filesystem::path program = program_of_ice();

    // Whether Windows should lock up the worker. Without that, a file that takes it over can do
    // everything that the user can.
    bool sandbox = true;

    // Whether other programs should get the memory first.
    bool in_background = false;

    // If the worker says nothing at all for so long, ICE gives up on it. That's more time than
    // the rules get for any file.
    std::chrono::milliseconds longest_silence = std::chrono::minutes(5);

    Engine engine = default_engine;
    bool builtin_rules = true;
    std::vector<RuleFile> rule_files; // from the user

    // What the worker gets to know about this. The same setup always finds the same things.
    [[nodiscard]] WorkerSetup to_setup() const;

    [[nodiscard]] static std::filesystem::path program_of_ice();
};

// One running worker. It ends together with this object.
class ScanWorker {
public:
    // Starts the worker and gives it the rules. Throws NoWorker if that doesn't work.
    explicit ScanWorker(const WorkerSettings& settings);
    ~ScanWorker();

    ScanWorker(const ScanWorker&) = delete;
    ScanWorker& operator=(const ScanWorker&) = delete;

    // How many rules there are in each of the files from the user.
    [[nodiscard]] const std::vector<std::uint32_t>& rule_count() const noexcept
    {
        return rule_count_;
    }

    // A pipe to the worker for one thread. Throws WorkerLost if the worker has ended.
    [[nodiscard]] std::unique_ptr<Pipe> new_pipe();

    // Lets the worker read this file, but nothing else. It uses the number to do that.
    [[nodiscard]] std::uint64_t give(const OpenFile& file) const;

    [[nodiscard]] bool has_ended() const noexcept;

    // Ends the worker because of this problem with it, and throws WorkerLost.
    [[noreturn]] void give_up(const std::exception& problem) const;

private:
    [[nodiscard]] WorkerReady set_up(const WorkerSettings& settings);

    std::shared_ptr<Patience> patience_;
    std::unique_ptr<LockedProcess> process_;
    std::mutex one_at_a_time_; // guards the main pipe
    std::unique_ptr<Pipe> main_pipe_;
    std::vector<std::uint32_t> rule_count_;
};

// Starts workers when somebody needs one. Many threads can use it at the same time.
class ScanWorkers {
public:
    explicit ScanWorkers(WorkerSettings settings) : settings_(std::move(settings)) {}

    [[nodiscard]] const WorkerSettings& settings() const noexcept { return settings_; }

    // The worker that all threads share. If nobody uses it anymore, it ends, and it doesn't
    // need any memory until somebody asks for it again. Throws NoWorker.
    [[nodiscard]] std::shared_ptr<ScanWorker> shared();

    // One more worker, only for a file that may have broken the last one. Throws NoWorker.
    [[nodiscard]] std::shared_ptr<ScanWorker> one_more() const
    {
        return std::make_shared<ScanWorker>(settings_);
    }

    // If a worker breaks, every thread wants one more at the same moment. They can wait for
    // each other with this lock, so the memory doesn't fill up.
    [[nodiscard]] std::unique_lock<std::mutex> wait_for_turn() { return std::unique_lock(turn_); }

    // A worker breaks, and one more breaks too. Is it the file, or doesn't any worker get
    // through on this PC? Another security program could stop all of them, for example. This
    // tries a harmless file, and throws NoWorker if that doesn't work either.
    void make_sure_that_they_work();

private:
    const WorkerSettings settings_;
    std::mutex mutex_; // guards shared_
    std::weak_ptr<ScanWorker> shared_;
    std::mutex turn_;
    std::atomic<bool> they_work_ = false;
};

// What one thread uses to talk to a worker. If something goes wrong, every function throws
// WorkerLost, and then this worker isn't of any use anymore.
class WorkerLine {
public:
    explicit WorkerLine(std::shared_ptr<ScanWorker> worker);
    ~WorkerLine();
    WorkerLine(WorkerLine&&) noexcept;
    WorkerLine& operator=(WorkerLine&&) = delete;

    // Tells the worker to read this file. `order` needs no number for the file.
    void send(const OpenFile& file, ScanOrder order);

    // Tells it to look at something that isn't in a file.
    void send(std::string text, TextKind kind);

    // Waits for the next answer to the order. It fits to the order, but nobody can know
    // whether it's true.
    [[nodiscard]] WorkerAnswer next_answer();

    // Whether the worker has ended, for example because of a file from another thread.
    [[nodiscard]] bool is_dead() const noexcept { return worker_->has_ended(); }

private:
    void send(const ScanOrder& order);
    void check(const ReadSoFar& progress);
    void check(const FileInside& file, std::size_t size);

    std::shared_ptr<ScanWorker> worker_;
    std::unique_ptr<Pipe> pipe_;
    std::uint64_t bytes_ = 0;   // how far the worker has come with the file
    std::uint64_t stop_at_ = 0; // where it should stop
    bool looks_inside_ = false; // whether it should say what is inside a program

    // What it may still say about the files in an archive.
    std::uint64_t files_left_ = 0;
    std::size_t bytes_left_ = 0;
};

} // namespace ice::platform
