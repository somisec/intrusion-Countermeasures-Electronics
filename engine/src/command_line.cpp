// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/command_line.h"

#include "ice/hidden_word.h"
#include "names.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <utility>

namespace ice {
namespace {

constexpr std::string_view blanks = " \t\r\n";

// No path that Windows can start is longer. And nobody writes a command with so many paths in it.
constexpr std::size_t longest_path = 1000;
constexpr std::size_t most_ways = 50;
constexpr std::size_t most_files = 100;

// A path without quotes can end at every blank. After so many of them, it's no path any more.
constexpr int most_ends = 12;

constexpr auto programs_that_do_what_arguments_say = hidden_words(
    "addinutil", "at", "atbroker", "autohotkey", "autohotkey64", "autoit3", "bash", "bitsadmin",
    "bun", "certoc", "certutil", "cmd", "cmstp", "conhost", "control", "cscript", "curl",
    "customshellhost", "deno", "diantz", "diskshadow", "explorer", "extexport", "forfiles", "ftp",
    "hh", "ieexec", "infdefaultinstall", "installutil", "java", "javaw", "lua", "makecab",
    "mavinject", "microsoft.workflow.compiler", "mmc", "mofcomp", "msbuild", "msdt", "mshta",
    "msiexec", "netsh", "node", "odbcconf", "offlinescannershell", "pcalua", "pcwrun", "perl",
    "php", "pnputil", "powershell", "powershell_ise", "presentationhost", "provlaunch", "pwsh",
    "python", "pythonw", "rasautou", "reg", "regasm", "register-cimprovider", "regsvcs", "regsvr32",
    "ruby", "rundll32", "runexehelper", "runonce", "runscripthelper", "schtasks", "scp",
    "scriptrunner", "settingsynchost", "setupugc", "sftp", "sh", "ssh", "ssh-keygen", "stordiag",
    "syncappvpublishingserver", "ttdinject", "tttracer", "verclsid", "winget", "wlrmdr", "wmic",
    "workfolders", "wscript", "wsl", "wt", "wuauclt", "xwizard");

constexpr std::array endings_that_run{
    // Windows
    ".appref-ms", ".application", ".bat", ".chm", ".cmd", ".com", ".cpl", ".dll", ".exe", ".hta",
    ".inf", ".js", ".jse", ".lnk", ".msc", ".msi", ".ocx", ".pif", ".ps1", ".ps1xml", ".psm1",
    ".reg", ".scr", ".sct", ".settingcontent-ms", ".sys", ".url", ".vbe", ".vbs", ".ws", ".wsf",
    ".wsh",
    // Office, which also runs commands from a table
    ".csv", ".iqy", ".one", ".slk", ".wll", ".xll",
    // Visual Studio
    ".csproj", ".proj", ".sln", ".targets", ".vbproj", ".vcxproj",
    // Other programs, and web servers
    ".ahk", ".asp", ".aspx", ".ashx", ".asmx", ".au3", ".cgi", ".jar", ".jsp", ".jspx", ".php",
    ".php3", ".php4", ".php5", ".php7", ".php8", ".phar", ".pht", ".phtml", ".pl", ".pm", ".py",
    ".pyw", ".rb", ".sh"};

bool has(std::string_view text, auto part)
{
    return text.find(part) != std::string_view::npos;
}

bool is_letter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

std::string_view without_blanks_around(std::string_view text)
{
    const std::size_t start = std::min(text.find_first_not_of(blanks), text.size());
    text.remove_prefix(start);
    return text.substr(0, text.find_last_not_of(blanks) + 1);
}

// Whether a whole path can start here, such as C:\a.exe, %TEMP%\a.exe or \\server\folder\a.exe.
bool starts_a_path(std::string_view text, std::size_t at)
{
    const char before = at == 0 ? ' ' : text[at - 1];
    if (is_letter(before) || is_digit(before)) {
        return false;
    }
    text.remove_prefix(at);
    if (text.size() >= 3 && is_letter(text[0]) && text[1] == ':') {
        return text[2] == '\\' || text[2] == '/';
    }
    if (text.starts_with("\\\\")) {
        return before != ':' && before != '\\';
    }
    // PowerShell writes %TEMP% as $env:TEMP.
    return text.starts_with("$env:") ||
           (text.starts_with('%') && text.size() > 1 && is_letter(text[1]));
}

// A file has a folder in front of it, or an ending.
bool could_be_a_file(std::string_view text)
{
    if (text.size() < 3 || text.size() > longest_path || has(text, "://")) {
        return false;
    }
    const bool is_option = text[0] == '-' || text[0] == '/';
    if (text.find_first_of("\\/", is_option ? 1 : 0) < text.size()) {
        return true;
    }
    const std::size_t dot = text.rfind('.');
    return !is_option && dot < text.size() - 1 && text.size() - dot <= 6;
}

class FileSearch {
public:
    // Paths that start with a drive or a variable. They are found wherever they are, such as in
    // --config=C:\a.ini, or in a command that is the argument of another one.
    void add_whole_paths(std::string_view arguments)
    {
        for (std::size_t at = 0; at < arguments.size() && has_space(); ++at) {
            if (starts_a_path(arguments, at)) {
                add_every_end(arguments.substr(at));
            }
        }
    }

    // Names such as evil.js, which are seen from some folder.
    void add_words(std::string_view arguments)
    {
        std::size_t start = 0;
        for (std::size_t at = 0; at <= arguments.size() && has_space(); ++at) {
            if (at == arguments.size() || ends_a_word(arguments, at)) {
                add(arguments.substr(start, at - start));
                start = at + 1;
            }
        }
    }

    // And names with blanks, which need quotes.
    void add_quoted(std::string_view arguments, char quote)
    {
        std::size_t start = std::min(arguments.find(quote), arguments.size());
        while (start < arguments.size() && has_space()) {
            const std::size_t end = arguments.find(quote, start + 1);
            if (end == std::string_view::npos) {
                return;
            }
            add(arguments.substr(start + 1, end - start - 1));
            start = end;
        }
    }

    [[nodiscard]] std::vector<std::string> take() { return std::move(files_); }

private:
    [[nodiscard]] bool has_space() const { return files_.size() < most_files; }

    static bool ends_a_word(std::string_view text, std::size_t at)
    {
        // Many options have their file right behind them, such as /i:a.sct. But in C:\a.sct and in
        // https://example.com, the colon belongs to the rest.
        if (text[at] == ':') {
            return at + 1 < text.size() && text[at + 1] != '\\' && text[at + 1] != '/';
        }
        return has(" \t\r\n\"'`,;=&|<>(){}", text[at]);
    }

    void add_every_end(std::string_view text)
    {
        // After the name of a library, rundll32 wants a comma and the name of a function.
        constexpr std::string_view possible_ends = " \t\r\n\"'`,;&|<>){}";
        constexpr std::string_view never_in_a_name = "\t\r\n\"|<>";
        std::size_t end = 0;
        for (int i = 0; i < most_ends && end < text.size(); ++i) {
            end = std::min(text.find_first_of(possible_ends, end + 1), text.size());
            add(text.substr(0, end));
            if (end < text.size() && has(never_in_a_name, text[end])) {
                return;
            }
        }
    }

    void add(std::string_view text)
    {
        text = without_blanks_around(text);
        if (could_be_a_file(text) && has_space() &&
            std::ranges::find(files_, text) == files_.end()) {
            files_.emplace_back(text);
        }
    }

    std::vector<std::string> files_;
};

} // namespace

std::vector<Command> ways_to_read(std::string_view command)
{
    // The key RunOnceEx has a | between a library and its function, and two of them in front of a
    // program. They can't be a part of any name.
    constexpr std::string_view borders = " \t\r\n|";
    command = without_blanks_around(command);
    command.remove_prefix(std::min(command.find_first_not_of(borders), command.size()));
    if (command.empty()) {
        return {};
    }
    const auto split = [command](std::size_t start, std::size_t end) {
        return Command{
            std::string(command.substr(start, end - start)),
            std::string(without_blanks_around(command.substr(std::min(end + 1, command.size()))))};
    };
    if (command.starts_with('"')) {
        const std::size_t end = std::min(command.find('"', 1), command.size());
        return end > 1 ? std::vector{split(1, end)} : std::vector<Command>();
    }
    std::vector<Command> ways;
    for (std::size_t end = 0; end < command.size() && ways.size() < most_ways;) {
        end = std::min(command.find_first_of(borders, end + 1), command.size());
        if (end > longest_path && !ways.empty()) {
            break;
        }
        // Several blanks in a row don't make a new name.
        if (!has(borders, command[end - 1])) {
            ways.push_back(split(0, end));
        }
    }
    return ways;
}

std::vector<std::string> possible_files(std::string_view arguments)
{
    FileSearch search;
    search.add_whole_paths(arguments);
    search.add_words(arguments);
    search.add_quoted(arguments, '"');
    search.add_quoted(arguments, '\'');
    return search.take();
}

std::string short_name_of(std::string_view program)
{
    if (const std::size_t border = program.find_last_of("\\/:"); border < program.size()) {
        program.remove_prefix(border + 1);
    }
    std::string name = in_small_letters(program);
    if (name.ends_with(".exe")) {
        name.resize(name.size() - 4);
    }
    return name;
}

bool can_run(std::string_view file_name)
{
    const std::string name = in_small_letters(file_name);
    return std::ranges::any_of(endings_that_run,
                               [&name](std::string_view ending) { return name.ends_with(ending); });
}

bool does_what_arguments_say(std::string_view program)
{
    return is_one_of(short_name_of(program), programs_that_do_what_arguments_say);
}

} // namespace ice
