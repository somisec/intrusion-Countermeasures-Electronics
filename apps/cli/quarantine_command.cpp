// SPDX-License-Identifier: GPL-3.0-or-later
#include "quarantine_command.h"

#include "wording.h"

#include "ice/platform/paths.h"
#include "ice/platform/quarantine.h"

#include <windows.h>

#include <cstdint>
#include <exception>
#include <format>
#include <iostream>
#include <optional>
#include <string_view>

namespace {

using ice::platform::Quarantine;
using ice::platform::to_display;

// Only a clear yes counts. No answer at all is a no.
bool user_says_yes()
{
    std::string answer;
    std::getline(std::cin, answer);
    if (answer.ends_with('\r')) {
        answer.pop_back();
    }
    return answer == "y" || answer == "Y" || answer == "yes" || answer == "Yes" || answer == "YES";
}

ExitCode show_quarantine()
{
    const Quarantine quarantine(ice::platform::default_quarantine_folder());
    const auto files = quarantine.list();
    if (files.empty()) {
        print_line(stdout, "The quarantine is empty.");
        return ExitCode::ok;
    }

    print_line(stdout, "Number  Moved on          File");
    for (const auto& file : files) {
        if (!file.problem.empty()) {
            print_line(stdout,
                       std::format("{:>6}  can't be restored: {}", file.number, file.problem));
            continue;
        }
        const std::wstring path(file.record.original_path.begin(), file.record.original_path.end());
        print_line(stdout, std::format("{:>6}  {}  {}", file.number,
                                       local_time(file.record.moved_at), to_display(path)));
        print_line(stdout, std::format("{:26}{}", "", file.record.reason));
    }
    print_line(stdout, std::format("\nPut a file back with: ice quarantine restore <number>\n"
                                   "The files are kept in {}",
                                   to_display(quarantine.folder())));
    return ExitCode::ok;
}

ExitCode restore(unsigned number)
{
    Quarantine quarantine(ice::platform::default_quarantine_folder());
    const std::filesystem::path path = quarantine.restore(number);
    print_line(stdout, std::format("Put back {}\nA scan reported this file as malicious. Only "
                                   "open it if you are sure that it's safe.",
                                   to_display(path)));
    return ExitCode::ok;
}

} // namespace

void offer_quarantine(const std::vector<Finding>& findings)
{
    if (findings.empty()) {
        return;
    }

    const std::string archives = warning_about_archives(findings);
    const std::string question =
        findings.size() == 1
            ? std::format(
                  "\nMove the malicious file to quarantine? It can't run there, and you can "
                  "put it back. {}[y/n] ",
                  archives)
            : std::format("\nMove the {} malicious files to quarantine? They can't run there, and "
                          "you can put them back. {}[y/n] ",
                          with_commas(findings.size()), archives);
    std::fwrite(question.data(), 1, question.size(), stdout);
    std::fflush(stdout);
    if (!user_says_yes()) {
        print_line(stdout, "Nothing was moved.");
        return;
    }

    Quarantine quarantine(ice::platform::default_quarantine_folder());
    for (const Finding& finding : findings) {
        try {
            const unsigned number = quarantine.add(finding.path, finding.sha256, finding.reason);
            print_line(stdout, std::format("Moved to quarantine as number {}: {}", number,
                                           to_display(finding.path)));
        } catch (const std::exception& error) {
            print_line(stdout, std::format("Not moved: {}", error.what()));
        }
    }
    print_line(stdout, "\nSee what is in quarantine with: ice quarantine");
}

ExitCode quarantine_command(Arguments arguments)
{
    if (arguments.empty()) {
        return show_quarantine();
    }
    if (arguments.next() == L"restore" && !arguments.empty()) {
        const std::optional<unsigned> number = to_number(arguments.next());
        if (number && arguments.empty()) {
            return restore(*number);
        }
    }
    throw WrongUsage("use \"ice quarantine\" to see the files, and \"ice quarantine restore 1\" "
                     "to put number 1 back");
}
