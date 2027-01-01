// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/command_tricks.h"

#include "ice/command_line.h"
#include "ice/hidden_word.h"
#include "names.h"
#include "utf8.h"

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

// So many letters with a sign between them that isn't needed, as in p^o^w^e^r.
constexpr int many_signs = 3;

// A normal shortcut has nothing behind its end. But if a program overwrites a longer file, a small
// part of that one can be left.
constexpr std::uint64_t many_extra_bytes = 4096;

// Nobody reads a longer one.
constexpr std::size_t longest_command_to_show = 300;

// Programs of Windows, in small letters and without .exe
constexpr auto powershell = hidden_words("powershell", "pwsh");
constexpr auto web_page_program = hidden_words("mshta");
constexpr auto library_program = hidden_words("rundll32");
constexpr auto setup_of_libraries = hidden_words("regsvr32");
constexpr auto installer = hidden_words("msiexec");
constexpr auto script_programs = hidden_words("wscript", "cscript");

// What downloads something. The first ones are commands, and the others are parts of longer texts.
constexpr auto downloads =
    hidden_words("curl", "wget", "iwr", "irm", "certutil", "bitsadmin", "invoke-webrequest",
                 "invoke-restmethod", "start-bitstransfer");
constexpr auto parts_of_downloads = hidden_words("downloadstring", "downloadfile", "downloaddata",
                                                 "net.webclient", "winhttprequest", "xmlhttp");

// What makes PowerShell run a text, or start a program.
constexpr auto runs_text = hidden_words("iex", "invoke-expression");
constexpr auto parts_that_run_text = hidden_words("[scriptblock]::create", "reflection.assembly");
constexpr auto starts = hidden_words("start", "saps", "start-process", "invoke-item");

constexpr auto parts_from_registry = hidden_words("hkcu:", "hklm:", "hkey_", "win32.registry");
constexpr auto parts_of_scripts =
    hidden_words("javascript:", "vbscript:", "<script", "runhtmlapplication");
constexpr auto scrambled_parts = hidden_words("frombase64string", "[char[]]", "-bxor");
constexpr auto script_as_library = hidden_words("scrobj");
constexpr HiddenWord option_for_scrambled("encodedcommand");

// Windows runs these with its own programs for scripts.
constexpr std::array<std::string_view, 5> endings_of_scripts{".js", ".jse", ".vbe", ".vbs", ".wsf"};

bool is_letter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool has(std::string_view text, std::string_view part)
{
    return text.find(part) != std::string_view::npos;
}

bool has_ending(std::string_view word, const auto& endings)
{
    return std::ranges::any_of(endings,
                               [word](std::string_view ending) { return word.ends_with(ending); });
}

// The parts of a text between all of these characters.
std::vector<std::string_view> parts_between(std::string_view text, std::string_view borders)
{
    std::vector<std::string_view> parts;
    while (!text.empty()) {
        const std::size_t end = std::min(text.find_first_of(borders), text.size());
        if (end > 0) {
            parts.push_back(text.substr(0, end));
        }
        text.remove_prefix(std::min(end + 1, text.size()));
    }
    return parts;
}

// cmd.exe and PowerShell leave out these signs, so p^o^w^e^r and p`o`w`e`r are both power.
std::string without_useless_signs(std::string_view command)
{
    std::string text(command);
    std::erase_if(text, [](char c) { return c == '^' || c == '`'; });
    return text;
}

// There can be anything in the address of a web page. This only leaves its start, such as https://
std::string without_addresses(std::string_view text)
{
    constexpr std::string_view sign = "://";
    std::string result;
    while (!text.empty()) {
        const std::size_t place = text.find(sign);
        if (place == std::string_view::npos) {
            result += text;
            break;
        }
        result += text.substr(0, place + sign.size());
        text.remove_prefix(place + sign.size());
        text.remove_prefix(std::min(text.find_first_of(" \t\r\n\"'|<>);"), text.size()));
    }
    return result;
}

// A command in a form that makes it easy to find something in it.
class CommandText {
public:
    explicit CommandText(std::string_view command)
        : text_(without_addresses(in_small_letters(without_useless_signs(command)))),
          words_(parts_between(text_, " \t\r\n\v\f\"'(){}[];,&|<>=+"))
    {
        names_.reserve(words_.size());
        for (const std::string_view word : words_) {
            // The last part of any other path is only the name of a folder or a file.
            const bool is_path = word.find_first_of("\\/") < word.size();
            names_.push_back(is_path && !word.ends_with(".exe") ? std::string(word)
                                                                : short_name_of(word));
        }
    }
    CommandText(const CommandText&) = delete; // the words are a part of the text
    CommandText& operator=(const CommandText&) = delete;

    [[nodiscard]] const std::string& text() const noexcept { return text_; }
    [[nodiscard]] const std::vector<std::string_view>& words() const noexcept { return words_; }

    // Where the first one of these is. At the end, if there is none.
    [[nodiscard]] std::size_t place_of_part(const auto& parts) const
    {
        std::size_t first = text_.size();
        for (const HiddenWord& part : parts) {
            first = std::min(first, text_.find(part.word()));
        }
        return first;
    }

    // The same for whole words. For a program, that's its name without the folder.
    [[nodiscard]] std::size_t place_of_word(const auto& words) const
    {
        for (std::size_t i = 0; i < words_.size(); ++i) {
            if (is_one_of(names_[i], words)) {
                return static_cast<std::size_t>(words_[i].data() - text_.data());
            }
        }
        return text_.size();
    }

    [[nodiscard]] bool has_part(const auto& parts) const
    {
        return place_of_part(parts) < text_.size();
    }
    [[nodiscard]] bool has_word(const auto& words) const
    {
        return place_of_word(words) < text_.size();
    }

private:
    std::string text_; // in small letters
    std::vector<std::string_view> words_;
    std::vector<std::string> names_; // of the same words, if they are programs
};

// Nothing if this isn't Base64.
std::optional<std::vector<std::uint8_t>> from_base64(std::string_view text)
{
    constexpr std::string_view digits =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::vector<std::uint8_t> bytes;
    std::uint32_t bits = 0;
    int count = 0;
    for (const char c : text.substr(0, text.find('='))) {
        const std::size_t digit = digits.find(c);
        if (digit == std::string_view::npos) {
            return std::nullopt;
        }
        bits = bits << 6 | static_cast<std::uint32_t>(digit);
        count += 6;
        if (count >= 8) {
            count -= 8;
            bytes.push_back(static_cast<std::uint8_t>(bits >> count));
        }
    }
    return bytes;
}

// A short text in one line, without anything that could do harm in a terminal.
std::string to_show(std::string_view text)
{
    std::string line;
    for (const char c : text) {
        const bool is_blank = static_cast<unsigned char>(c) <= ' ' || c == '\x7F';
        if (!is_blank) {
            line += c;
        } else if (!line.empty() && line.back() != ' ') {
            line += ' ';
        }
    }
    if (line.size() > longest_command_to_show) {
        std::size_t end = longest_command_to_show;
        while ((static_cast<unsigned char>(line[end]) & 0xC0) == 0x80) {
            --end; // not in the middle of a character
        }
        line = line.substr(0, end) + "...";
    }
    return line;
}

// PowerShell takes all of these in front of an option, and also two of them.
std::string_view without_dashes(std::string_view option)
{
    for (int i = 0; i < 2; ++i) {
        for (const std::string_view dash : {"-", "/", "\u2013", "\u2014", "\u2015"}) {
            if (option.starts_with(dash)) {
                option.remove_prefix(dash.size());
                break;
            }
        }
    }
    return option;
}

// PowerShell can get its command as Base64. Gives the real one.
std::optional<std::string> scrambled_for_powershell(std::string_view command)
{
    const std::string readable = without_useless_signs(command);
    const std::vector<std::string_view> words = parts_between(readable, " \t\r\n\v\f\"'");
    for (std::size_t i = 1; i < words.size(); ++i) {
        // The option can be as short as -e
        const std::string option = in_small_letters(without_dashes(words[i - 1]));
        if (option.empty() || option.size() == words[i - 1].size() ||
            (!option_for_scrambled.word().starts_with(option) && option != "ec")) {
            continue;
        }
        const std::optional<std::vector<std::uint8_t>> bytes = from_base64(words[i]);
        if (!bytes || bytes->size() < 6) {
            continue;
        }
        std::string text = utf8_from_utf16(*bytes);
        const auto readable_letters =
            std::ranges::count_if(text, [](char c) { return c >= ' ' && c <= '~'; });
        if (static_cast<std::size_t>(readable_letters) * 2 > text.size()) {
            return to_show(text);
        }
    }
    return std::nullopt;
}

// Whether there are signs in the middle of words that cmd.exe or PowerShell leave out.
bool has_useless_signs(std::string_view command)
{
    int count = 0;
    for (std::size_t i = 1; i + 1 < command.size(); ++i) {
        const bool is_useless = command[i] == '^' || command[i] == '`' || command[i] == '"';
        count += is_useless && is_letter(command[i - 1]) && is_letter(command[i + 1]) ? 1 : 0;
    }
    return count >= many_signs;
}

// cmd.exe can take single letters out of a variable: %comspec:~4,1%. Harmless commands only do
// that with the date and the time, to give a file a name.
bool is_made_of_single_letters(std::string_view text)
{
    int count = 0;
    for (std::size_t at = text.find(":~"); at < text.size(); at = text.find(":~", at + 1)) {
        const std::string_view before = text.substr(0, at);
        count += before.ends_with("date") || before.ends_with("time") ? 0 : 1;
    }
    return count >= many_signs;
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
        if (name == std::string_view::npos || file.find(':', name) == std::string_view::npos) {
            return false;
        }
        // After an option, or in a variable such as %date:~0,4%, it means something else.
        return !has(file, " /") && !has(file, " -") && !has(file.substr(name), "%");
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
    const CommandText text(command);
    const bool in_powershell = text.has_word(powershell);

    const std::optional<std::string> real_command =
        in_powershell ? scrambled_for_powershell(command) : std::nullopt;
    if (real_command) {
        add("hidden_command",
            std::format("it gives PowerShell a scrambled command, so that nobody sees what it "
                        "does. In plain text, that's: {}",
                        *real_command));
    } else if (has_useless_signs(command) || is_made_of_single_letters(text.text()) ||
               (in_powershell && text.has_part(scrambled_parts))) {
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
    if (runs_hidden_file(command)) {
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
