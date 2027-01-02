// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/program_news.h"
#include "pipe.h"

#include <windows.h>

#include <optional>
#include <string>

namespace ice::platform {

// The end of ICE of the pipe from ice-service.exe, see program_pipe.h.
class NewsListener {
public:
    // Gives nothing if there is no such pipe right now. Throws std::runtime_error if it's from
    // somebody else than `owner`, or from another version of ICE.
    //
    // Everything that waits ends as soon as somebody sets the event `stop`.
    [[nodiscard]] static std::optional<NewsListener> open(const std::wstring& pipe,
                                                          const std::wstring& owner, HANDLE stop);

    // Waits for the next news. Throws PipeClosed if the service is gone, PipeSilent if it's time to
    // stop, and DamagedData if the service says something that makes no sense.
    [[nodiscard]] ProgramNews next();

private:
    explicit NewsListener(Pipe pipe) : pipe_(std::move(pipe)) {}

    Pipe pipe_;
};

} // namespace ice::platform
