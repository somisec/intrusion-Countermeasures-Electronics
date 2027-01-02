// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/archive_findings.h"
#include "ice/checked_files.h"
#include "ice/file_type.h"
#include "ice/knowledge.h"
#include "ice/platform/scan_worker.h"
#include "ice/program_info.h"
#include "ice/scan_messages.h"
#include "ice/score.h"
#include "ice/shortcut_info.h"
#include "ice/signature_info.h"
#include "ice/verdict.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace ice::platform {

class WindowsError;

// What a scan says about a file that Windows doesn't let ICE read. Mostly, that's an
// error. But if another antivirus blocks the file, that's a finding: ICE must not call it
// a file that couldn't be checked, and leave it at that.
//
// The result has no hash, so nobody can move this file to quarantine or trust it.
[[nodiscard]] ScanResult result_without_contents(const WindowsError& error);

// Whether ICE has only found commands from attacks, in files that can't run. Write-ups about
// hacking are full of them, and so are the saved pages of a browser. Only call this if there is a
// finding.
[[nodiscard]] bool is_only_a_text(const std::filesystem::path& path, const ScanResult& result);

// Everything that ICE can find out about a file.
struct FileDetails {
    ScanResult result; // the same as from a scan
    std::uint64_t size = 0;
    FileType type = FileType::unknown;
    SignatureInfo signature;
    Score score;                        // it's only more than 0 for a Windows program
    std::optional<ProgramInfo> program; // the same
    std::string program_problem;        // why there is nothing about the program
    std::optional<ShortcutInfo> shortcut;

    // Only for an archive. If there are more files in it, the rest is left out.
    static constexpr std::size_t most_files_inside = 1000;
    struct Inside {
        std::string name;
        bool is_listed = true;
        FileInside::State state = FileInside::State::complete;
        FileType type = FileType::unknown;
        std::uint64_t size = 0;
    };
    std::vector<Inside> files_inside;
};

// Scans one file after another. Every thread needs its own.
//
// It opens the files and decides about them, but it never looks at what is in them. A worker
// does that.
class FileScanner {
public:
    // All three have to stay in memory as long as the scanner is in use. With `checked`,
    // scan() doesn't read files again that were clean and haven't changed since then. It also
    // adds new clean files.
    FileScanner(const Knowledge& knowledge, ScanWorkers& workers, CheckedFiles* checked = nullptr);
    ~FileScanner();

    FileScanner(const FileScanner&) = delete;
    FileScanner& operator=(const FileScanner&) = delete;

    // If the file can't be read, the result says "error" with the reason, so nobody mistakes
    // it for a clean file. A file that another antivirus blocks is malicious. If there is a
    // finding in a genuine part of Windows, it is dismissed. A file that breaks the worker is
    // suspicious.
    //
    // Throws NoWorker if nothing can look into files anymore.
    [[nodiscard]] ScanResult scan(const std::filesystem::path& path);

    // The same, but it gives nothing if there is more than this to read. Everything that comes
    // out of an archive counts as well. And a file can grow in the meantime: malware could write
    // to it faster than ICE reads it, and keep ICE busy forever.
    [[nodiscard]] std::optional<ScanResult> scan(const std::filesystem::path& path,
                                                 std::uint64_t most_bytes);

    // Does the same for a file that somebody asks about, and gives all the details. With
    // `look_inside`, they also have everything that is in a program. If the result is an error,
    // there is nothing else.
    [[nodiscard]] FileDetails inspect(const std::filesystem::path& path, bool look_inside = true);

    // Runs the rules over something that isn't in a file, such as a command in the registry. Gives
    // the ones that match.
    //
    // If the text breaks the worker, it gets a second chance, like a file. Somebody can be waiting
    // for the answer, so `before_second_chance` is called then.
    [[nodiscard]] std::vector<RuleInfo>
    check_text(const std::string& text, TextKind kind = TextKind::command,
               const std::function<void()>& before_second_chance = {});

    // Scans a large file in small steps, so there is time for other work in between. The
    // file is closed then, so other programs hardly ever have to wait for ICE. Call start()
    // once, and then go_on() until it gives the result.
    //
    // If somebody changes the file in the meantime, the result can be wrong. So this is only
    // for a caller who notices that, and then scans the file again.
    void start(const std::filesystem::path& path);
    [[nodiscard]] std::optional<ScanResult> go_on();

private:
    class Steps;

    [[nodiscard]] WorkerLine& shared_line();
    [[nodiscard]] const CheckedFiles::File* find_unchanged(const std::filesystem::path& path) const;
    [[nodiscard]] std::optional<ScanResult> read_and_decide(const std::filesystem::path& path,
                                                            std::uint64_t most_bytes,
                                                            FileDetails* details,
                                                            bool look_inside = false);
    [[nodiscard]] std::optional<ScanResult> scan_with(WorkerLine& line,
                                                      const std::filesystem::path& path,
                                                      std::uint64_t most_bytes,
                                                      FileDetails* details, bool look_inside);
    [[nodiscard]] ScanResult decide(const std::filesystem::path& path, const FileReport& report,
                                    const std::optional<ArchiveFindings>& inside,
                                    FileDetails* details = nullptr) const;
    [[nodiscard]] ScanResult result_if_it_breaks_the_worker(const std::filesystem::path& path,
                                                            const WorkerLost& error) const;

    const Knowledge& knowledge_;
    ScanWorkers& workers_;
    CheckedFiles* checked_;
    std::optional<WorkerLine> line_; // to the worker that all threads share, for scan()
    std::unique_ptr<Steps> steps_;   // only while a scan in steps is going on
};

} // namespace ice::platform
