// SPDX-License-Identifier: GPL-3.0-or-later
#include "inspect_command.h"

#include "archive_text.h"
#include "knowledge_options.h"
#include "program_text.h"
#include "startup_text.h"
#include "wording.h"

#include "ice/file_type.h"
#include "ice/knowledge.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/text.h"
#include "ice/sha256.h"
#include "ice/verdict.h"

#include <cstdint>
#include <filesystem>
#include <format>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace {

struct Options {
    std::filesystem::path file;
    KnowledgeOptions knowledge;
    bool show_functions = false;
};

Options read_options(Arguments arguments)
{
    Options options;
    while (!arguments.empty()) {
        const std::wstring_view word = arguments.next();
        if (read_knowledge_option(word, arguments, options.knowledge)) {
            continue;
        }
        if (word == L"--functions") {
            options.show_functions = true;
        } else if (word.starts_with(L"--")) {
            throw WrongUsage(std::format("there is no option {}", ice::platform::to_utf8(word)));
        } else if (options.file.empty()) {
            options.file = to_path(word);
        } else {
            throw WrongUsage("inspect takes one file. Put quotes around a path with spaces");
        }
    }
    if (options.file.empty()) {
        throw WrongUsage("inspect needs a file");
    }
    std::error_code ignored; // if this check fails, opening the file shows the real problem
    if (std::filesystem::is_directory(options.file, ignored)) {
        throw std::runtime_error(std::format("{} is a folder. To look for malware in it, use scan",
                                             ice::platform::to_display(options.file)));
    }
    return options;
}

std::string what_is_inside(const ice::platform::FileDetails& details, bool show_functions)
{
    if (details.program) {
        std::string text = describe_program(*details.program, show_functions);
        const bool has_functions =
            !details.program->imports.empty() || !details.program->exports.empty();
        if (has_functions && !show_functions) {
            text += "\n\nAdd --functions to see the names of the functions.";
        }
        return text;
    }
    if (details.shortcut) {
        return describe_shortcut(*details.shortcut);
    }
    if (!details.program_problem.empty()) {
        return std::format("ICE can't look inside, because {}.", details.program_problem);
    }
    return "ICE can only look inside Windows programs, ZIP files and shortcuts for now.";
}

} // namespace

ExitCode inspect_command(Arguments arguments)
{
    const Options options = read_options(std::move(arguments));
    const auto tell = [](const std::string& message) { print_line(stdout, message); };

    ice::Knowledge knowledge = load_knowledge(options.knowledge, tell);
    knowledge.trusted = trusted_files().read();
    ice::platform::ScanWorkers workers(to_worker_settings(options.knowledge, tell));
    // As long as this is here, the worker doesn't end.
    const std::shared_ptr<ice::platform::ScanWorker> worker = start_worker(workers, tell);

    const ice::platform::FileDetails details =
        ice::platform::FileScanner(knowledge, workers).inspect(options.file);
    print_line(stdout, describe(options.file, details.result));
    const ice::Verdict verdict = details.result.verdict();
    if (verdict == ice::Verdict::error || !details.result.sha256()) {
        return verdict == ice::Verdict::error ? ExitCode::incomplete : ExitCode::malware_found;
    }
    print_line(stdout, std::format("    type: {}", ice::to_string(details.type)));
    print_line(stdout, std::format("    size: {}", size_text(details.size)));
    print_line(stdout, std::format("    SHA-256: {}", ice::to_hex(*details.result.sha256())));
    print_line(stdout, std::format("    signature: {}", describe_signature(details.signature)));
    const bool has_score = details.type == ice::FileType::windows_program;
    if (has_score && details.score.points < ice::warning_from) { // otherwise, it's up there
        print_line(stdout, describe_reason(ice::to_reason(details.score)));
    }
    const std::uint64_t files_inside = details.result.files_inside().value_or(0);
    if (files_inside == 0 || details.program) {
        print_line(stdout, "");
        print_line(stdout, what_is_inside(details, options.show_functions));
    }
    if (files_inside > 0) { // a program can be both, for example if it unpacks itself
        print_line(stdout, "");
        print_line(stdout, describe_archive(details.files_inside, files_inside));
    }
    return verdict == ice::Verdict::clean ? ExitCode::ok : ExitCode::malware_found;
}
