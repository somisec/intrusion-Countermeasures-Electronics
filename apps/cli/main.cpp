// SPDX-License-Identifier: GPL-3.0-or-later
// ice, the command-line scanner.

#include "ice/platform/file_hash.h"
#include "ice/platform/text.h"
#include "ice/sha256.h"

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <format>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace {

// What ice reports back to scripts that call it.
constexpr int exit_ok = 0;
constexpr int exit_failed = 1;
constexpr int exit_wrong_usage = 2;

constexpr std::string_view usage = "Usage:\n"
                                   "  ice hash <file>   Print the SHA-256 of a file\n"
                                   "  ice --version     Print the version\n"
                                   "  ice --help        Show this text";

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

void print_line(std::FILE* stream, std::string_view text)
{
    std::fwrite(text.data(), 1, text.size(), stream);
    std::fputc('\n', stream);
}

int hash(const std::filesystem::path& path)
{
    std::error_code ignored; // if this check fails, hash_file reports the real problem
    if (std::filesystem::is_directory(path, ignored)) {
        throw std::runtime_error(
            std::format("{} is a folder, not a file", ice::platform::to_utf8(path.native())));
    }

    print_line(stdout, ice::to_hex(ice::platform::hash_file(path)));
    return exit_ok;
}

int run(std::span<wchar_t*> args)
{
    // args[0] is the name of the program itself.
    const std::wstring_view command = args.size() > 1 ? args[1] : L"";

    if (command == L"hash" && args.size() == 3) {
        return hash(args[2]);
    }
    if (command == L"--version" && args.size() == 2) {
        print_line(stdout, "ice " ICE_VERSION);
        return exit_ok;
    }
    if (command == L"--help" && args.size() == 2) {
        print_line(stdout, usage);
        return exit_ok;
    }

    print_line(stderr, usage);
    return exit_wrong_usage;
}

} // namespace

// wmain is Windows' version of main that also accepts non-English file names.
int wmain(int argc, wchar_t** argv)
{
    const Utf8Console console;
    try {
        return run(std::span(argv, static_cast<std::size_t>(argc)));
    } catch (const std::exception& error) {
        print_line(stderr, std::format("ice: {}", error.what()));
        return exit_failed;
    }
}
