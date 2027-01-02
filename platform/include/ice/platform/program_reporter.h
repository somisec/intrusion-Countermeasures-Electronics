// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <functional>
#include <string>

namespace ice::platform {

// The inside of ice-service.exe. Only few accounts may ask Windows which programs start, so there
// is a service for that, and it does nothing else. It tells every user about their own programs,
// through a pipe that nobody else can open. ICE in the background listens there, and decides.
//
// The service never opens a file or a program, and never does what somebody else says.

struct ReporterSettings {
    // Only the tests have others. The id of the user comes behind the name of the pipe.
    std::wstring name_of_session = L"ICE antivirus programs";
    std::wstring name_of_pipes = normal_name_of_pipes();

    [[nodiscard]] static std::wstring normal_name_of_pipes();
};

// Works until somebody sets the event `stop`, and calls `is_ready` as soon as it has started.
// Throws WindowsError if Windows doesn't tell ICE about programs.
void report_programs(const ReporterSettings& settings, void* stop,
                     const std::function<void()>& is_ready);

} // namespace ice::platform
