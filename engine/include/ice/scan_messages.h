// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/file_type.h"
#include "ice/learned_score.h"
#include "ice/program_info.h"
#include "ice/rule_info.h"
#include "ice/sha256.h"
#include "ice/signs.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace ice {

// Somebody can make a file that takes over the program that looks into it. So ICE has a
// program of its own for that, ice-worker.exe, and Windows keeps it locked up. These are the
// messages between ICE and the worker.
//
// If a file does take over the worker, there can be anything in what it says. So every read
// function here checks all of a message, and throws DamagedData if it makes no sense.

// The first message to the worker.
struct WorkerSetup {
    std::string version; // both programs have to belong together
    Engine engine = default_engine;
    bool builtin_rules = true;
    std::vector<RuleFile> rule_files; // from the user
};

// The answer to that.
struct WorkerReady {
    std::string problem;                   // such as a mistake in a rule. Empty if all is well
    std::vector<std::uint32_t> rule_count; // for each of the files from the user
};

// Tells the worker to read a file. It gives the answers below, and then it waits for the next
// order.
struct ScanOrder {
    std::uint64_t file = 0;       // the open file, as a number that the worker can use
    std::uint64_t most_bytes = 0; // it stops after this many
    bool is_new = true;           // or it goes on where the last order ended
    std::uint64_t size = 0;       // of a new file, when ICE opened it
    std::string extension;        // of a new file, such as ".exe"
    bool look_inside = false;     // of a new file: whether to say what is inside a program
};

// How far the worker has come. It also says this now and then while it reads a large file, so
// ICE knows that it's still at work.
struct ReadSoFar {
    enum class State { still_reading, stopped, end_of_file };
    State state = State::still_reading;
    std::uint64_t bytes = 0; // of this file, over all orders
};

// Windows doesn't give it the contents, for example because the drive is gone.
struct CantRead {
    std::uint32_t error = 0; // from GetLastError()
};

// What is in the file. The worker says it after the end of the file, and that's the end of
// the order as well.
struct FileReport {
    Sha256Digest hash{};
    FileType type = FileType::unknown;
    bool rules_left_out = false;         // see is_virtual_disk()
    std::vector<RuleInfo> matches;       // the rules that found something
    std::string problem;                 // why the rules couldn't finish. Empty if they could
    std::vector<FoundSign> signs;        // only for a Windows program
    std::optional<LearnedScore> learned; // the same, but the model doesn't know .NET

    // Only for a Windows program, and only if the order was to look inside.
    std::optional<ProgramInfo> program;
    std::string program_problem; // why there is nothing about the program. Empty if there is
};

using WorkerAnswer = std::variant<ReadSoFar, CantRead, FileReport>;

[[nodiscard]] std::vector<std::uint8_t> to_bytes(const WorkerSetup& setup);
[[nodiscard]] std::vector<std::uint8_t> to_bytes(const WorkerReady& ready);
[[nodiscard]] std::vector<std::uint8_t> to_bytes(const ScanOrder& order);
[[nodiscard]] std::vector<std::uint8_t> to_bytes(const WorkerAnswer& answer);

[[nodiscard]] WorkerSetup read_worker_setup(std::span<const std::uint8_t> message);
[[nodiscard]] WorkerReady read_worker_ready(std::span<const std::uint8_t> message);
[[nodiscard]] ScanOrder read_scan_order(std::span<const std::uint8_t> message);
[[nodiscard]] WorkerAnswer read_worker_answer(std::span<const std::uint8_t> message);

} // namespace ice
