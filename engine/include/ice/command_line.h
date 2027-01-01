// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace ice {

// In many places, what Windows should start is only a text:
//
//     "C:\Program Files\App\app.exe" -minimized
//     rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL
//
// These functions take it apart. They don't know which files there are, so they can only say what
// a part of it could mean. All texts are in UTF-8.

struct Command {
    std::string program;
    std::string arguments;

    bool operator==(const Command&) const = default;
};

// Without quotes, a path with blanks can end at every blank. Windows tries them from the left to
// the right, until there is a program with that name. So this command starts C:\Program.exe, if
// somebody has put a program there:
//
//     C:\Program Files\App\app.exe
//
// This gives everything that Windows could try, in the same order.
[[nodiscard]] std::vector<Command> ways_to_read(std::string_view command);

// Everything in the arguments that could be a file, such as a script or a library.
[[nodiscard]] std::vector<std::string> possible_files(std::string_view arguments);

// The name of a program in small letters, without its folder and its .exe, such as "powershell".
[[nodiscard]] std::string short_name_of(std::string_view program);

// Whether Windows runs a file with this name after a double-click, or whether there is another
// program that runs it, such as PHP. Everything else can only be opened, such as a text.
[[nodiscard]] bool can_run(std::string_view file_name);

// Whether this is a program that does whatever its arguments say, such as cmd.exe. Then it means
// nothing that the program itself belongs to Windows.
[[nodiscard]] bool does_what_arguments_say(std::string_view program);

} // namespace ice
