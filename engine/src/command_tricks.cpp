// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/command_tricks.h"

#include "command_text.h"
#include "ice/command_line.h"
#include "ice/hidden_word.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <iterator>
#include <optional>
#include <string>
#include <utility>

namespace ice {
namespace {

// Nobody needs so many blanks in a row, except to push the rest out of sight.
constexpr std::size_t many_blanks = 100;

// A normal shortcut has nothing behind its end. But if a program overwrites a longer file, a small
// part of that one can be left.
constexpr std::uint64_t many_extra_bytes = 4096;

// Programs of Windows, in small letters and without .exe
constexpr auto web_page_program = hidden_words("mshta");
constexpr auto library_program = hidden_words("rundll32");
constexpr auto setup_of_libraries = hidden_words("regsvr32");
constexpr auto installer = hidden_words("msiexec");
constexpr auto script_programs = hidden_words("wscript", "cscript");

// What downloads something. The first ones are commands, and the others are parts of longer texts.
constexpr auto downloads =
    hidden_words("curl", "wget", "iwr", "irm", "certutil", "bitsadmin", "finger", "nslookup",
                 "invoke-webrequest", "invoke-restmethod", "start-bitstransfer");
constexpr auto parts_of_downloads = hidden_words("downloadstring", "downloadfile", "downloaddata",
                                                 "net.webclient", "winhttprequest", "xmlhttp");

// What makes PowerShell run a text, or start a program.
constexpr auto runs_text = hidden_words("iex", "invoke-expression");
constexpr auto parts_that_run_text = hidden_words("[scriptblock]::create", "reflection.assembly");
constexpr auto starts = hidden_words("start", "saps", "start-process", "invoke-item");

constexpr auto parts_from_registry = hidden_words("hkcu:", "hklm:", "hkey_", "win32.registry");
constexpr auto parts_of_scripts =
    hidden_words("javascript:", "vbscript:", "<script", "runhtmlapplication");
constexpr auto script_as_library = hidden_words("scrobj");

// Windows runs these with its own programs for scripts.
constexpr std::array<std::string_view, 5> endings_of_scripts{".js", ".jse", ".vbe", ".vbs", ".wsf"};

bool has_ending(std::string_view word, const auto& endings)
{
    return std::ranges::any_of(endings,
                               [word](std::string_view ending) { return word.ends_with(ending); });
}

bool runs_from_internet(const CommandText& command, bool in_powershell)
{
    const std::string& text = command.text();
    const bool has_address = has(text, "http://") || has(text, "https://") || has(text, "ftp://");
    if (has_address && (command.has_word(web_page_program) || command.has_word(installer) ||
                        command.has_word(setup_of_libraries))) {
        return true;
    }

    // With \\example.com@80\files\a.exe, Windows treats a web page like a folder.
    const bool does_what_arguments_say = std::ranges::any_of(
        command.words(), [](std::string_view word) { return ice::does_what_arguments_say(word); });
    for (const std::string_view word : command.words()) {
        const bool is_web_folder =
            word.starts_with("\\\\") &&
            (has(word, "@ssl\\") || has(word, "@80\\") || has(word, "\\davwwwroot\\"));
        if (is_web_folder && (does_what_arguments_say || can_run(word))) {
            return true;
        }
    }

    const std::size_t download =
        std::min(command.place_of_word(downloads), command.place_of_part(parts_of_downloads));
    if (download == text.size()) {
        return false;
    }
    const CommandText rest(std::string_view(text).substr(download));
    if (in_powershell && (command.has_word(runs_text) || command.has_part(parts_that_run_text) ||
                          rest.has_word(starts))) {
        return true;
    }
    // curl https://example.com/a | cmd
    if (const std::size_t pipe = rest.text().find('|'); pipe < rest.text().size()) {
        const CommandText next(std::string_view(rest.text()).substr(pipe));
        if (!next.words().empty() && ice::does_what_arguments_say(next.words().front())) {
            return true;
        }
    }
    // curl https://example.com/a -o a.exe & a.exe
    std::vector<std::string_view> files;
    std::ranges::copy_if(rest.words(), std::back_inserter(files), can_run);
    std::ranges::sort(files);
    return std::ranges::adjacent_find(files) != files.end();
}

bool has_disguised_script(const CommandText& command)
{
    // A class in the registry can be a script, and then this library runs it.
    if (command.words().size() > 1 &&
        command.words().front().ends_with(script_as_library[0].word() + ".dll")) {
        return true;
    }
    if (command.has_word(setup_of_libraries)) {
        return command.has_part(script_as_library) && has(command.text(), "/i:");
    }
    // With this option, it doesn't matter what the script is called.
    return command.has_word(script_programs) && has(command.text(), "//e:") &&
           std::ranges::none_of(command.words(), [](std::string_view word) {
               return has_ending(word, endings_of_scripts);
           });
}

// Windows can keep a whole file behind another one: C:\photo.jpg:program.exe. Only few programs
// show that there is something.
bool runs_hidden_file(std::string_view command)
{
    return std::ranges::any_of(possible_files(command), [](std::string_view file) {
        const std::size_t name = file.find_last_of("\\/");
        if (name == std::string_view::npos || file.find(':', name) >= file.size() - 1) {
            return false; // there is nothing behind the colon
        }
        // After an option, or in a variable such as %date:~0,4%, it means something else. A few
        // installers put two numbers behind the name of a program: a.exe {12AB-...}:{34CD-...}
        return !has(file, " /") && !has(file, " -") && !has(file, " {") &&
               !has(file.substr(name), "%");
    });
}

// How many bytes this blank has in UTF-8, or 0 if it's something else.
std::size_t size_of_blank(std::string_view text)
{
    constexpr std::array<std::string_view, 4> others{
        "\u00A0", "\u200B", "\u2800", "\u3000"}; // there are more of them than the normal one
    if (text[0] == ' ' || (text[0] >= '\t' && text[0] <= '\r')) {
        return 1;
    }
    for (const std::string_view blank : others) {
        if (text.starts_with(blank)) {
            return blank.size();
        }
    }
    return 0;
}

// The longest row of blanks with something behind it.
std::size_t most_blanks_in(std::string_view command)
{
    std::size_t most = 0;
    std::size_t count = 0;
    while (!command.empty()) {
        const std::size_t size = size_of_blank(command);
        if (size == 0) {
            most = std::max(most, std::exchange(count, 0));
        } else {
            ++count;
        }
        command.remove_prefix(std::max<std::size_t>(size, 1));
    }
    return most;
}

} // namespace

std::vector<RuleInfo> tricks_in(std::string_view command)
{
    std::vector<RuleInfo> tricks;
    const auto add = [&tricks](std::string_view name, std::string explanation) {
        tricks.push_back({.name = std::string(name),
                          .description = std::move(explanation),
                          .verdict = Verdict::suspicious});
    };
    const std::optional<std::string> real_command = scrambled_for_powershell(command);
    const std::string everything =
        std::string(command) + (real_command ? ' ' + *real_command : std::string());
    const CommandText text(everything);
    const bool in_powershell = text.has_word(names_of_powershell);

    if (in_powershell && real_command) {
        add("hidden_command",
            std::format("it gives PowerShell a scrambled command, so that nobody sees what it "
                        "does. In plain text, that's: {}",
                        to_show(*real_command)));
    } else if (is_hard_to_read(command, text)) {
        add("hidden_command", "its command is scrambled, so that nobody sees what it does");
    }
    if (runs_from_internet(text, in_powershell)) {
        add("download_and_run", "it runs something straight from the internet");
    } else if (has_disguised_script(text)) {
        add("disguised_script", "it runs a script that looks like something else");
    }
    if ((text.has_word(web_page_program) || text.has_word(library_program)) &&
        text.has_part(parts_of_scripts)) {
        add("script_in_command", "there is a whole script in its command, so there is no file "
                                 "that an antivirus could check");
    }
    if (in_powershell && (text.has_word(runs_text) || text.has_part(parts_that_run_text)) &&
        text.has_part(parts_from_registry)) {
        add("command_in_registry", "it gets its real command from the registry, so there is no "
                                   "file that an antivirus could check");
    }
    if (runs_hidden_file(everything)) {
        add("hidden_file", "it runs something that is hidden behind another file, where Windows "
                           "doesn't show it");
    }
    if (const std::size_t blanks = most_blanks_in(command); blanks >= many_blanks) {
        add("hidden_end",
            std::format("there are {} blanks in a row in its command, so that nobody sees the end "
                        "of it",
                        blanks));
    }
    return tricks;
}

std::vector<RuleInfo> tricks_in(const ShortcutInfo& shortcut)
{
    std::string command;
    for (const std::string& target : shortcut.targets) {
        command += '"' + target + "\" ";
    }
    std::vector<RuleInfo> tricks = tricks_in(command + shortcut.arguments);
    if (shortcut.extra_bytes > many_extra_bytes) {
        tricks.push_back({.name = "data_in_shortcut",
                          .description = std::format("there are {} KB of something else behind the "
                                                     "end of this shortcut. A normal one has "
                                                     "nothing there",
                                                     shortcut.extra_bytes / 1024),
                          .verdict = Verdict::suspicious});
    }
    return tricks;
}

} // namespace ice
