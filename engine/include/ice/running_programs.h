// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/program_news.h"
#include "ice/windows_reports.h"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ice {

// Turns the reports of Windows into news for the users of the PC. For that, it remembers which
// programs are running right now.
//
// Everybody only gets to know about their own programs, because there can be a password in a
// command. That also goes for the programs of Windows itself, which don't belong to anybody here.
class RunningPrograms {
public:
    // The folder in the way of the core of Windows, such as \Device\HarddiskVolume3\Windows
    explicit RunningPrograms(std::u16string folder_of_windows);

    struct News {
        std::string user; // such as S-1-5-21-...-1001
        ProgramNews news;
    };

    // At first, Windows gives a list of all programs and all files that are in use already.
    void was_running(const ProcessReport& report);
    [[nodiscard]] std::optional<News> had_loaded(const LoadReport& report);

    // `real_parent` is the program that has made this one, whatever the report says. These news
    // have to wait for the next function, because only that one knows the file of the program.
    void has_started(const ProcessReport& report, std::uint32_t real_parent, std::uint64_t time);
    [[nodiscard]] std::optional<News> has_loaded(const LoadReport& report);

    void has_ended(const ProcessReport& report);

    // For a user who has just started to listen.
    [[nodiscard]] std::vector<ProgramNews> programs_of(std::string_view user) const;

    // Every user of whom there is a program.
    [[nodiscard]] std::vector<std::string> users() const;

    // For a new list from Windows.
    void forget_all() noexcept { programs_.clear(); }

private:
    struct Program {
        std::string user;
        std::string name;
        ProgramStarted news; // without a file as long as nobody knows it
    };

    [[nodiscard]] Program& add(const ProcessReport& report);
    [[nodiscard]] std::u16string file_of(std::uint32_t process) const;
    [[nodiscard]] bool is_kept_by_windows(std::u16string_view file) const;

    std::u16string folder_of_windows_; // with a \ at the end
    std::map<std::uint32_t, Program> programs_;
};

} // namespace ice
