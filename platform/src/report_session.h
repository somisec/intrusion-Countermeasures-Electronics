// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "unique_handle.h"

#include <windows.h>

#include <cstdint>
#include <exception>
#include <functional>
#include <span>
#include <string>
#include <thread>

struct _EVENT_RECORD;

namespace ice::platform {

// Asks the core of Windows for its reports about programs, see ice/windows_reports.h. Windows
// calls this event tracing. It works for the whole PC, so only few accounts may do it: an
// administrator, and the one of ice-service.exe.
class ReportSession {
public:
    struct Report {
        enum class Kind {
            program_was_running, // these two are the list of everything that is there already
            code_was_loaded,
            program_started,
            code_loaded,
            program_ended,
            lost, // Windows was too slow for everything that happened
        };
        Kind kind = Kind::lost;
        std::uint32_t process = 0; // that has caused it
        std::uint64_t time = 0;    // in steps of 100 nanoseconds since 1601
        std::span<const std::uint8_t> contents;
    };

    // Gets every report, one after the other, from another thread. It must not throw.
    using OnReport = std::function<void(const Report&)>;

    // Windows knows the session by its name, and only has one with this name. Throws WindowsError
    // if that doesn't work.
    ReportSession(std::wstring name, OnReport on_report);
    ~ReportSession();

    ReportSession(const ReportSession&) = delete;
    ReportSession& operator=(const ReportSession&) = delete;

    // An event that is set as soon as there are no more reports, because somebody has ended the
    // session. An administrator can do that.
    [[nodiscard]] HANDLE has_ended() const noexcept { return has_ended_.get(); }

private:
    static void WINAPI on_event(_EVENT_RECORD* event);

    std::wstring name_;
    OnReport on_report_;
    std::uint64_t listener_ = 0;
    UniqueHandle has_ended_;
    std::thread thread_;
};

// Ends a session that nobody listens to anymore. Without that, it goes on until the next start of
// the PC. It doesn't matter if there is none.
void end_report_session(const std::wstring& name);

// Windows keeps a list of who may use these two, and ice-service.exe has to be on it.
[[nodiscard]] const GUID& id_of_session();
[[nodiscard]] const GUID& id_of_core();

// The right that an account needs for it.
inline constexpr wchar_t right_for_reports[] = L"SeSystemProfilePrivilege";

} // namespace ice::platform
