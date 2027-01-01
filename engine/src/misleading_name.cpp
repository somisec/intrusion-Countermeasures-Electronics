// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/misleading_name.h"

#include "ice/command_line.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>

namespace ice {
namespace {

// Things that people open without a second thought.
struct Kind {
    std::string_view name;
    std::array<std::string_view, 9> endings;
};
constexpr std::array harmless_kinds{
    Kind{"a document", {".pdf", ".doc", ".docx", ".rtf", ".odt"}},
    Kind{"a text", {".txt"}},
    Kind{"a table", {".xls", ".xlsx", ".ods"}},
    Kind{"a presentation", {".ppt", ".pptx", ".odp"}},
    Kind{"a picture", {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".tif", ".tiff"}},
    Kind{"music", {".mp3", ".wav", ".flac", ".m4a", ".wma", ".ogg"}},
    Kind{"a video", {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm", ".mpg", ".mpeg"}},
};
constexpr std::string_view an_archive = "an archive";

// These don't count if there's another ending after them. Many archives that unpack themselves
// end in ".7z.exe", and "Company.Html.exe" is a normal name for a program as well.
constexpr std::array more_harmless_kinds{
    Kind{an_archive, {".zip", ".rar", ".7z"}},
    Kind{"a web page", {".htm", ".html"}},
    Kind{"a table", {".csv"}},
    Kind{"a picture", {".svg"}},
    Kind{"a log", {".log"}},
};

// After a double-click on one of these names, Windows runs what is in the file. In the first
// group, that has to be a program, and ICE can see that from the contents.
constexpr std::array endings_of_programs{".exe", ".scr", ".com", ".pif", ".cpl"};
constexpr std::array endings_of_scripts{".bat", ".cmd", ".vbs", ".vbe",
                                        ".jse", ".wsf", ".hta", ".msi"};
// In this group, a harmless ending before it means nothing. Windows itself writes shortcuts
// such as "invoice.pdf.lnk", and parts of web pages can be called "table.xls.js".
constexpr std::string_view ending_of_shortcuts = ".lnk";
constexpr std::array<std::string_view, 2> other_endings{".js", ending_of_shortcuts};

// U+202E, the "right-to-left override". Nobody needs it to write a name, not even in Arabic
// or Hebrew.
constexpr std::string_view turns_text_around = "\xE2\x80\xAE";

std::string to_lower(std::string_view text)
{
    std::string result(text);
    std::ranges::transform(result, result.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
    });
    return result;
}

bool contains(const auto& list, std::string_view ending)
{
    return !ending.empty() && std::ranges::find(list, ending) != list.end();
}

// Gives an empty text if the ending isn't one of these.
std::string_view kind_of(std::string_view ending, const auto& kinds)
{
    const auto kind = std::ranges::find_if(
        kinds, [ending](const Kind& one) { return contains(one.endings, ending); });
    return kind != kinds.end() ? kind->name : std::string_view();
}

// The last dot and everything after it.
std::string_view ending_of(std::string_view name)
{
    const std::size_t dot = name.rfind('.');
    return dot != std::string_view::npos ? name.substr(dot) : std::string_view();
}

// Attackers put many blanks before the real ending, so it's far outside of the window. And
// browsers add a number if somebody downloads the same file twice: "invoice.pdf (1).exe".
std::string_view without_padding(std::string_view name)
{
    const auto trim = [](std::string_view text) {
        return text.substr(0, text.find_last_not_of(" _") + 1);
    };
    name = trim(name);
    if (name.ends_with(')')) {
        const std::size_t bracket = name.find_last_not_of("0123456789", name.size() - 2);
        if (bracket != std::string_view::npos && name[bracket] == '(') {
            name = trim(name.substr(0, bracket));
        }
    }
    return name;
}

// Windows makes shortcuts such as invoice.pdf.lnk as well, but those open the document.
std::string misleading_shortcut(const ShortcutInfo& shortcut, std::string_view name)
{
    std::string small = to_lower(name);
    if (!small.ends_with(ending_of_shortcuts) ||
        std::ranges::none_of(shortcut.targets, does_what_arguments_say)) {
        return {};
    }
    small.resize(small.size() - ending_of_shortcuts.size());
    const std::string_view kind = kind_of(ending_of(without_padding(small)), harmless_kinds);
    return kind.empty() ? std::string()
                        : std::format("Windows hides the end of its name, {}, so it looks like {}. "
                                      "But opening it runs a command",
                                      ending_of_shortcuts, kind);
}

} // namespace

std::string misleading_name(const FileReport& report, std::string_view name)
{
    std::string trick = misleading_name(report.type, name, report.is_archive);
    if (trick.empty() && report.shortcut) {
        trick = misleading_shortcut(*report.shortcut, name);
    }
    return trick;
}

std::string misleading_name(FileType type, std::string_view name, bool is_archive)
{
    const std::string small = to_lower(name);
    const std::string_view ending = ending_of(small);
    const bool program = type == FileType::windows_program;
    const bool runs =
        (program && contains(endings_of_programs, ending)) || contains(endings_of_scripts, ending);

    if (small.find(turns_text_around) != std::string::npos &&
        (program || runs || contains(endings_of_programs, ending) ||
         contains(other_endings, ending))) {
        return std::format("an invisible character turns the end of its name around, to hide that "
                           "it's really {}",
                           ending);
    }
    if (program) {
        std::string_view kind = kind_of(ending, harmless_kinds);
        if (kind.empty()) {
            kind = kind_of(ending, more_harmless_kinds);
        }
        if (!kind.empty() && !(is_archive && kind == an_archive)) {
            return std::format("it's a Windows program, but it has the name of {}", kind);
        }
    }
    if (runs) {
        const std::string_view first =
            without_padding(std::string_view(small).substr(0, small.size() - ending.size()));
        const std::string_view kind = kind_of(ending_of(first), harmless_kinds);
        if (!kind.empty()) {
            return std::format("Windows normally hides the end of its name, {}, so it looks like "
                               "{}. But opening it runs a program",
                               ending, kind);
        }
    }
    return {};
}

FileType type_from_name(std::string_view name)
{
    return contains(endings_of_programs, ending_of(to_lower(name))) ? FileType::windows_program
                                                                    : FileType::unknown;
}

std::string_view last_name_of(std::string_view path)
{
    // Nearly all archives use the first one. For an archive in an archive, ICE adds the last one.
    for (const std::string_view border : {"/", "\\", " > "}) {
        if (const std::size_t place = path.rfind(border); place != std::string_view::npos) {
            path.remove_prefix(place + border.size());
        }
    }
    return path;
}

} // namespace ice
