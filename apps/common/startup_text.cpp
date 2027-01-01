// SPDX-License-Identifier: GPL-3.0-or-later
#include "startup_text.h"

#include "wording.h"

#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "ice/verdict.h"

#include <algorithm>
#include <array>
#include <format>
#include <string_view>
#include <utility>

namespace {

using ice::platform::FileDetails;
using ice::platform::StartsWith;
using ice::platform::StartupEntry;

struct Group {
    StartsWith when;
    std::string_view title;
    std::string_view sentence; // behind the name of an entry
};
constexpr std::array groups{
    Group{StartsWith::sign_in, "When you sign in", "starts when you sign in"},
    Group{StartsWith::windows, "Together with Windows", "starts together with Windows"},
    Group{StartsWith::driver, "Drivers", "is a driver, and starts together with Windows"},
    Group{StartsWith::time_or_event, "At certain times, or when something happens",
          "starts at certain times, or when something happens"},
    Group{StartsWith::program, "Together with other programs", "starts with other programs"},
};

constexpr std::size_t width_of_name = 32;
constexpr std::size_t width_of_signer = 32;
constexpr std::size_t longest_command = 200;
constexpr std::size_t longest_command_in_finding = 2000;

// A letter can need up to four bytes in UTF-8. Only the first one doesn't look like 10xxxxxx.
bool starts_a_letter(char c)
{
    return (static_cast<unsigned char>(c) & 0xC0) != 0x80;
}

std::string shortened(std::string text, std::size_t longest)
{
    constexpr std::string_view dots = "...";
    if (static_cast<std::size_t>(std::ranges::count_if(text, starts_a_letter)) <= longest) {
        return text;
    }
    std::size_t letters = 0;
    std::size_t end = 0;
    for (; letters < longest - dots.size() || !starts_a_letter(text[end]); ++end) {
        letters += starts_a_letter(text[end]) ? 1U : 0U;
    }
    return text.substr(0, end).append(dots);
}

// A text with blanks behind it, so the next column starts at the same place in every line.
std::string column(std::string text, std::size_t width)
{
    text = shortened(std::move(text), width);
    const auto letters = static_cast<std::size_t>(std::ranges::count_if(text, starts_a_letter));
    return text + std::string(width - letters + 2, ' ');
}

std::string in_small_letters(std::string text)
{
    std::ranges::transform(text, text.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
    });
    return text;
}

// Somebody else has written this, so there can be anything in it.
std::string to_show(std::string_view text)
{
    return ice::platform::to_safe_utf8(ice::platform::to_utf16(text));
}

std::string signer_of(const FileDetails& file)
{
    if (file.result.verdict() == ice::Verdict::error) {
        return "(can't be read)";
    }
    switch (file.signature.state) {
    case ice::SignatureInfo::State::none:
        return "(not signed)";
    case ice::SignatureInfo::State::genuine:
        return file.signature.signer;
    case ice::SignatureInfo::State::changed:
        return "(wrong signature)";
    default:
        return "(doubtful signature)";
    }
}

bool is_genuine(const FileDetails* file)
{
    return file->signature.state == ice::SignatureInfo::State::genuine;
}

// A shortcut only leads to another file. If ICE has found that one, it's the one that counts.
bool leads_to_another(const CheckedEntry& checked, std::size_t file)
{
    return checked.details[file]->shortcut &&
           std::ranges::any_of(checked.details,
                               [](const FileDetails* other) { return !other->shortcut; });
}

bool belongs_to_windows(const CheckedEntry& checked)
{
    for (std::size_t i = 0; i < checked.details.size(); ++i) {
        if (!checked.details[i]->signature.is_windows && !leads_to_another(checked, i)) {
            return false;
        }
    }
    return !checked.entry.is_only_a_command;
}

// Most entries aren't interesting, and then this gives the number where they count.
std::size_t* reason_to_leave_out(const CheckedEntry& checked, LeftOut& left_out)
{
    const StartupEntry& entry = checked.entry;
    if (!entry.is_on) {
        return &left_out.turned_off;
    }
    if (entry.is_elsewhere) {
        return nullptr;
    }
    if (entry.files.empty()) {
        return entry.names_a_lost_file ? nullptr : &left_out.missing;
    }
    if (belongs_to_windows(checked)) {
        return &left_out.windows;
    }
    return entry.when == StartsWith::driver && std::ranges::all_of(checked.details, is_genuine)
               ? &left_out.drivers
               : nullptr;
}

// The lines for one entry. Empty if the list should leave it out.
std::string lines_for(const CheckedEntry& checked, const ListOptions& options, LeftOut& left_out)
{
    const StartupEntry& entry = checked.entry;
    if (std::size_t* const count = reason_to_leave_out(checked, left_out)) {
        ++*count;
        if (!options.show_all) {
            return {};
        }
    }

    const std::string command = shortened(to_show(entry.command), longest_command);
    std::string name = entry.name;
    std::string lines;
    const auto add = [&name, &lines](std::string signer, const std::string& what) {
        lines += "  " + column(std::exchange(name, ""), width_of_name) +
                 column(std::move(signer), width_of_signer) + what + '\n';
    };
    if (!entry.is_on) {
        add("(turned off)", command);
    } else if (entry.is_elsewhere) {
        add("(not checked)", command);
    } else if (entry.files.empty()) {
        add("(nothing there)", command);
    } else if (entry.is_only_a_command) {
        add("(only a command)", command);
    } else {
        // If a program of Windows runs a script, the script is what people want to know about.
        const bool only_windows = belongs_to_windows(checked);
        for (std::size_t i = 0; i < entry.files.size(); ++i) {
            if (!leads_to_another(checked, i) &&
                (only_windows || !checked.details[i]->signature.is_windows)) {
                add(signer_of(*checked.details[i]), ice::platform::to_display(entry.files[i]));
            }
        }
    }
    if (options.show_places) {
        add("", "where: " + entry.place);
    }
    return lines;
}

const Group& group_of(StartsWith when)
{
    return *std::ranges::find(groups, when, &Group::when);
}

} // namespace

std::string startup_list(const std::vector<CheckedEntry>& entries, const ListOptions& options,
                         LeftOut& left_out)
{
    std::string text;
    for (const Group& group : groups) {
        std::vector<std::string> lines;
        for (const CheckedEntry& checked : entries) {
            if (checked.entry.when == group.when) {
                if (std::string line = lines_for(checked, options, left_out); !line.empty()) {
                    lines.push_back(std::move(line));
                }
            }
        }
        if (!lines.empty()) {
            std::ranges::sort(lines, {}, in_small_letters);
            // Some programs write themselves into the settings of every account.
            lines.erase(std::unique(lines.begin(), lines.end()), lines.end());
            text += std::format("{}{}:\n", text.empty() ? "" : "\n", group.title);
            for (const std::string& line : lines) {
                text += line;
            }
        }
    }
    return text;
}

std::string describe_tricks(const StartupEntry& entry)
{
    if (entry.tricks.empty()) {
        return {};
    }
    const ice::RuleInfo& worst =
        *std::ranges::max_element(entry.tricks, {}, &ice::RuleInfo::verdict);
    std::string text =
        std::format("{}: {} {}", ice::to_string(worst.verdict),
                    shortened(entry.name, longest_command), group_of(entry.when).sentence);
    for (const ice::RuleInfo& trick : entry.tricks) {
        text += std::format("\n    {} ({})", to_show(trick.description), trick.name);
    }
    text += "\n    where: " + entry.place;
    if (!entry.command.empty()) {
        text += "\n    command: " + shortened(to_show(entry.command), longest_command_in_finding);
    }
    if (!entry.is_on) {
        text += "\n    It's turned off.";
    }
    return text;
}

std::string who_starts(const StartupEntry& entry)
{
    return std::format("    {} {}{}\n    where: {}", entry.name, group_of(entry.when).sentence,
                       entry.is_on ? "" : ", but it's turned off", entry.place);
}

std::string describe_shortcut(const ice::ShortcutInfo& shortcut)
{
    if (shortcut.targets.empty()) {
        return "This shortcut doesn't open a file, but for example a part of the Control Panel.";
    }
    std::string text = shortcut.targets.size() == 1
                           ? "This shortcut opens:"
                           : "This shortcut names more than one file. Windows opens the first one "
                             "that it finds, and doesn't show the others:";
    for (const std::string& target : shortcut.targets) {
        text += "\n    " + to_show(target);
    }
    if (!shortcut.arguments.empty()) {
        text += "\nIt also says:\n    " + to_show(shortcut.arguments);
    }
    return text;
}
