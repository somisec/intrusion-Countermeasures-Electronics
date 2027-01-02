// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/running_programs.h"

#include <algorithm>
#include <array>
#include <set>
#include <utility>

namespace ice {
namespace {

// The accounts of people, on this PC, in a company and with Microsoft. All others belong to
// Windows.
bool is_a_person(std::string_view user)
{
    return user.starts_with("S-1-5-21-") || user.starts_with("S-1-12-1-");
}

// Windows doesn't tell capitals from small letters.
bool starts_with(std::u16string_view text, std::u16string_view start)
{
    const auto small_letter = [](char16_t letter) {
        return letter >= u'A' && letter <= u'Z' ? static_cast<char16_t>(letter - u'A' + u'a')
                                                : letter;
    };
    return text.size() >= start.size() &&
           std::ranges::equal(text.substr(0, start.size()), start, {}, small_letter, small_letter);
}

} // namespace

RunningPrograms::RunningPrograms(std::u16string folder_of_windows)
    : folder_of_windows_(std::move(folder_of_windows) + u'\\')
{
}

RunningPrograms::Program& RunningPrograms::add(const ProcessReport& report)
{
    Program program{.user = report.user, .name = report.name, .news = {}};
    program.news.process = report.process;
    program.news.parent = report.parent;
    if (is_a_person(report.user)) { // nobody gets to know the others
        program.news.command = report.command;
        program.news.is_cut = report.command.size() >= ProcessReport::longest_command;
    }
    return programs_.insert_or_assign(report.process, std::move(program)).first->second;
}

std::u16string RunningPrograms::file_of(std::uint32_t process) const
{
    const auto program = programs_.find(process);
    return program == programs_.end() ? std::u16string() : program->second.news.file;
}

void RunningPrograms::was_running(const ProcessReport& report)
{
    static_cast<void>(add(report));
}

void RunningPrograms::has_started(const ProcessReport& report, std::uint32_t real_parent,
                                  std::uint64_t time)
{
    Program& program = add(report);
    program.news.time = time;
    program.news.parent_file = file_of(report.parent);
    if (real_parent != report.parent) {
        program.news.real_parent_file = file_of(real_parent);
    }
}

void RunningPrograms::has_ended(const ProcessReport& report)
{
    programs_.erase(report.process);
}

std::optional<RunningPrograms::News> RunningPrograms::had_loaded(const LoadReport& report)
{
    const auto found = programs_.find(report.process);
    // This list isn't in any order, so only the name says which file is the program itself.
    if (found == programs_.end() || !found->second.news.file.empty() ||
        !is_called(report.file, found->second.name)) {
        return std::nullopt;
    }
    Program& program = found->second;
    program.news.file = report.file;
    return is_a_person(program.user) ? std::optional(News{program.user, program.news})
                                     : std::nullopt;
}

std::optional<RunningPrograms::News> RunningPrograms::has_loaded(const LoadReport& report)
{
    const auto found = programs_.find(report.process);
    if (found == programs_.end()) {
        return std::nullopt;
    }
    Program& program = found->second;
    const bool is_itself = program.news.file.empty() && program.news.time != 0;
    if (is_itself) {
        program.news.file = report.file;
    }
    if (!is_a_person(program.user)) {
        return std::nullopt;
    }
    if (is_itself) {
        return News{program.user, program.news};
    }
    if (is_kept_by_windows(report.file)) {
        return std::nullopt;
    }
    return News{program.user, CodeLoaded{report.process, report.file}};
}

// Whether a file is in one of the folders that nearly everything comes from, and where only
// Windows and administrators can change something. A few others are open for everybody, such as
// C:\Windows\Temp. So this only leaves out the ones that it knows.
bool RunningPrograms::is_kept_by_windows(std::u16string_view file) const
{
    constexpr std::array with_everything_in_them{
        std::u16string_view(u"WinSxS\\"), std::u16string_view(u"assembly\\"),
        std::u16string_view(u"Microsoft.NET\\"), std::u16string_view(u"SystemApps\\"),
        std::u16string_view(u"System32\\DriverStore\\")};
    constexpr std::array without_folders_in_them{std::u16string_view(u"System32\\"),
                                                 std::u16string_view(u"SysWOW64\\")};
    if (!starts_with(file, folder_of_windows_)) {
        return false;
    }
    file.remove_prefix(folder_of_windows_.size());
    return std::ranges::any_of(with_everything_in_them,
                               [file](auto folder) { return starts_with(file, folder); }) ||
           std::ranges::any_of(without_folders_in_them, [file](auto folder) {
               return starts_with(file, folder) &&
                      file.find(u'\\', folder.size()) == std::u16string_view::npos;
           });
}

std::vector<ProgramNews> RunningPrograms::programs_of(std::string_view user) const
{
    std::vector<ProgramNews> news;
    for (const auto& [process, program] : programs_) {
        if (program.user == user && is_a_person(user) && !program.news.file.empty()) {
            news.emplace_back(program.news);
        }
    }
    return news;
}

std::vector<std::string> RunningPrograms::users() const
{
    std::set<std::string> users;
    for (const auto& [process, program] : programs_) {
        if (is_a_person(program.user)) {
            users.insert(program.user);
        }
    }
    return {users.begin(), users.end()};
}

} // namespace ice
