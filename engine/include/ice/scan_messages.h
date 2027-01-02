// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/file_type.h"
#include "ice/learned_score.h"
#include "ice/program_info.h"
#include "ice/rule_info.h"
#include "ice/sha256.h"
#include "ice/shortcut_info.h"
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

// Something that isn't in a file.
enum class TextKind : std::uint8_t {
    // From the registry, for example. Malware can be a command, and nothing else.
    command,

    // Some program is about to run this script. It's the same as in the memory of that program.
    script,

    // A program that another one has made in its memory, and is about to run.
    program,
};
inline constexpr TextKind last_text_kind = TextKind::program;

// Tells the worker to read a file. It gives the answers below, and then it waits for the next
// order.
struct ScanOrder {
    std::uint64_t file = 0;       // the open file, as a number that the worker can use
    std::uint64_t most_bytes = 0; // it stops after this many
    bool is_new = true;           // or it goes on where the last order ended
    std::uint64_t size = 0;       // of a new file, when ICE opened it
    std::string extension;        // of a new file, such as ".exe"
    bool look_inside = false;     // of a new file: whether to say what is inside a program

    // Or there is no file, and the worker should look at this.
    std::string text{};
    TextKind text_kind = TextKind::command;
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

// Why the worker hasn't seen everything in an archive.
enum class ArchiveProblem : std::uint8_t {
    list_damaged,   // the list of its files makes no sense
    too_many_files, // more than it can remember
    too_deep,       // archives in archives in archives
    too_much,       // it unpacks to far more than a normal archive
    too_slow,       // the rules need far too long for what is in it
    old_method,     // a large file in it is packed with a method from before 1993
};
inline constexpr ArchiveProblem last_archive_problem = ArchiveProblem::old_method;

// What is in the file. The worker says it after the end of the file, and that's the end of
// the order as well.
struct FileReport {
    Sha256Digest hash{};
    FileType type = FileType::unknown;
    bool is_archive = false;             // it can be a program at the same time
    bool rules_left_out = false;         // see is_virtual_disk()
    std::vector<RuleInfo> matches;       // the rules that found something
    std::string problem;                 // why the rules couldn't finish. Empty if they could
    std::vector<FoundSign> signs;        // only for a Windows program
    std::optional<LearnedScore> learned; // the same, but the model doesn't know .NET
    bool has_signature = false;          // the same. Nobody knows yet whether it's genuine

    // Only for a Windows program, and only if the order was to look inside.
    std::optional<ProgramInfo> program;
    std::string program_problem; // why there is nothing about the program. Empty if there is

    std::optional<ShortcutInfo> shortcut;         // only for a shortcut
    std::vector<ArchiveProblem> archive_problems; // only for an archive
};

// A file in an archive. The worker says this for every one of them, and the report about the
// archive itself comes at the end.
struct FileInside {
    enum class State : std::uint8_t {
        complete,
        damaged,        // the report is only about the first part of it
        missing,        // it's on the list of files, but there is nothing at its place
        needs_password, // so nobody can look into it
        unknown_method, // it's packed in a way that ICE doesn't know
    };

    std::string name; // with the names of the archives around it, such as "inner.zip > setup.exe"
    bool is_listed = true; // if not, most programs don't show this file to anybody
    State state = State::complete;
    std::uint64_t size = 0;           // unpacked
    std::optional<FileReport> report; // if there is anything to look at
};

using WorkerAnswer = std::variant<ReadSoFar, CantRead, FileInside, FileReport>;

[[nodiscard]] std::vector<std::uint8_t> to_bytes(const WorkerSetup& setup);
[[nodiscard]] std::vector<std::uint8_t> to_bytes(const WorkerReady& ready);
[[nodiscard]] std::vector<std::uint8_t> to_bytes(const ScanOrder& order);
[[nodiscard]] std::vector<std::uint8_t> to_bytes(const WorkerAnswer& answer);

[[nodiscard]] WorkerSetup read_worker_setup(std::span<const std::uint8_t> message);
[[nodiscard]] WorkerReady read_worker_ready(std::span<const std::uint8_t> message);
[[nodiscard]] ScanOrder read_scan_order(std::span<const std::uint8_t> message);
[[nodiscard]] WorkerAnswer read_worker_answer(std::span<const std::uint8_t> message);

} // namespace ice
