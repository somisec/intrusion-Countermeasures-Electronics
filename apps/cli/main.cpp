// SPDX-License-Identifier: GPL-3.0-or-later
// ice, the command-line scanner.

#include "arguments.h"
#include "cli.h"
#include "inspect_command.h"
#include "programs_command.h"
#include "quarantine_command.h"
#include "scan_command.h"
#include "scripts_command.h"
#include "startup_command.h"
#include "trust_command.h"
#include "watch_command.h"

#include "ice/file_type.h"
#include "ice/misleading_name.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/file_type.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "ice/sha256.h"

#include <windows.h>

#include <exception>
#include <filesystem>
#include <format>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace {

constexpr std::string_view usage =
    "Usage:\n"
    "  ice scan <folder>                 Look for known malware in a folder\n"
    "  ice startup                       Check everything that starts together with Windows\n"
    "  ice start                         Check new and changed files in the background\n"
    "  ice stop                          Stop that\n"
    "  ice scripts on                    Let Windows ask ICE before it runs a script\n"
    "  ice scripts off                   End that\n"
    "  ice programs on                   Check every program as soon as it starts\n"
    "  ice programs off                  End that\n"
    "  ice watch                         Check new and changed files in this window, until you\n"
    "                                    press Ctrl+C\n"
    "  ice quarantine                    Show the files in quarantine\n"
    "  ice quarantine restore <number>   Put one of them back\n"
    "  ice trust <file>                  Don't report this file anymore\n"
    "  ice trust                         Show how many files you trust\n"
    "  ice hash <file>                   Print the SHA-256 of a file\n"
    "  ice type <file>                   Say what a file is, whatever its name says\n"
    "  ice inspect <file>                Show what is inside a program\n"
    "  ice --version                     Print the version\n"
    "  ice --help                        Show this text\n"
    "\n"
    "Options for scan, startup, start, watch and inspect:\n"
    "  --hashes <file>      A list of known malware, with one SHA-256 per line\n"
    "  --rules <file>       More rules, written in the YARA language\n"
    "  --no-builtin-rules   Don't use the rules that come with ICE\n"
    "  --engine <name>      Run the rules with \"yara-x\", or with \"ice\" for our own engine,\n"
    "                       which knows less of the language\n"
    "  --no-sandbox         Look into files without a sandbox. Only for a PC where Windows\n"
    "                       can't start it, because it's less safe\n"
    "\n"
    "Options for scan:\n"
    "  --quarantine         Ask to move what the scan finds to quarantine\n"
    "  --all                Check all files. Normally, a scan leaves out clean files that\n"
    "                       haven't changed since the last one\n"
    "  --show-all           Show every file that ICE reads, so you see what is new or has\n"
    "                       changed\n"
    "  --threads <number>   How many files to check at once. Normally as many as your\n"
    "                       processor can handle. 1 can be faster on an old hard disk\n"
    "  --show-texts         Show the texts with commands from attacks, such as write-ups about\n"
    "                       hacking. They can't run by themselves\n"
    "  --show-errors        Show which files couldn't be checked, and why\n"
    "  --show-ignored       Show the findings that don't count, and why\n"
    "\n"
    "Options for startup:\n"
    "  --show-all           Show everything, also what belongs to Windows or is turned off\n"
    "  --show-places        Show where it is, such as in which key of the registry\n"
    "\n"
    "Options for start and watch:\n"
    "  <folder>             What to check instead of your own folder. There can be several\n"
    "  --show-all           Show every file that gets checked. Only for watch\n"
    "\n"
    "Options for inspect:\n"
    "  --functions          Show the names of all functions that the program uses and offers";

// Switches the console to UTF-8, so letters like å, ä and ö show up correctly,
// and puts the old setting back at the end.
class Utf8Console {
public:
    Utf8Console() noexcept : previous_(GetConsoleOutputCP()) { SetConsoleOutputCP(CP_UTF8); }

    ~Utf8Console()
    {
        if (previous_ != 0) {
            SetConsoleOutputCP(previous_);
        }
    }

    Utf8Console(const Utf8Console&) = delete;
    Utf8Console& operator=(const Utf8Console&) = delete;

private:
    UINT previous_;
};

// For the commands that take one file and nothing else.
std::filesystem::path read_file_name(Arguments& arguments, const char* explanation)
{
    std::filesystem::path path = ice::platform::to_long_path(arguments.value(explanation));
    if (!arguments.empty()) {
        throw WrongUsage(explanation);
    }
    std::error_code ignored; // if this check fails, opening the file shows the real problem
    if (std::filesystem::is_directory(path, ignored)) {
        throw std::runtime_error(
            std::format("{} is a folder, not a file", ice::platform::to_display(path)));
    }
    return path;
}

ExitCode hash_command(Arguments arguments)
{
    const std::filesystem::path path =
        read_file_name(arguments, "hash needs one file. Put quotes around a path with spaces");
    print_line(stdout, ice::to_hex(ice::platform::hash_file(path)));
    return ExitCode::ok;
}

ExitCode type_command(Arguments arguments)
{
    const std::filesystem::path path =
        read_file_name(arguments, "type needs one file. Put quotes around a path with spaces");
    const ice::FileType type = ice::platform::type_of_file(path);
    print_line(stdout, type != ice::FileType::unknown
                           ? ice::to_string(type)
                           : "unknown. Many files have nothing at their start that tells what they "
                             "are, for example texts");
    const std::string trick =
        ice::misleading_name(type, ice::platform::to_utf8(path.filename().native()));
    if (!trick.empty()) {
        print_line(stdout, std::format("Careful: {}.", trick));
    }
    return ExitCode::ok;
}

ExitCode run(Arguments arguments)
{
    if (arguments.empty()) {
        print_line(stderr, usage);
        return ExitCode::wrong_usage;
    }
    const std::wstring command = arguments.next();
    if (command == L"scan") {
        return scan_command(std::move(arguments));
    }
    if (command == L"startup") {
        return startup_command(std::move(arguments));
    }
    if (command == L"start") {
        return start_command(std::move(arguments));
    }
    if (command == L"stop") {
        return stop_command(std::move(arguments));
    }
    if (command == L"scripts") {
        return scripts_command(std::move(arguments));
    }
    if (command == L"programs") {
        return programs_command(std::move(arguments));
    }
    if (command == L"watch") {
        return watch_command(std::move(arguments));
    }
    if (command == L"quarantine") {
        return quarantine_command(std::move(arguments));
    }
    if (command == L"trust") {
        return trust_command(std::move(arguments));
    }
    if (command == L"hash") {
        return hash_command(std::move(arguments));
    }
    if (command == L"type") {
        return type_command(std::move(arguments));
    }
    if (command == L"inspect") {
        return inspect_command(std::move(arguments));
    }
    if (command == L"--version") {
        print_line(stdout, "ice " ICE_VERSION);
        return ExitCode::ok;
    }
    if (command == L"--help") {
        print_line(stdout, usage);
        return ExitCode::ok;
    }
    throw WrongUsage(std::format("there is no command {}", ice::platform::to_utf8(command)));
}

} // namespace

// wmain is Windows' version of main that also accepts non-English file names.
int wmain(int argc, wchar_t** argv)
{
    // From here on, Windows only loads DLLs from its own folder. A linker flag in
    // CMakeLists.txt does the same for the DLLs that ICE needs to start.
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    const Utf8Console console;
    try {
        // argv[0] is the name of the program itself.
        return static_cast<int>(run(Arguments({argv + 1, argv + argc})));
    } catch (const WrongUsage& error) {
        print_line(stderr, std::format("ice: {}\n\n{}", error.what(), usage));
        return static_cast<int>(ExitCode::wrong_usage);
    } catch (const std::exception& error) {
        print_line(stderr, std::format("ice: {}", error.what()));
        return static_cast<int>(ExitCode::failed);
    }
}
