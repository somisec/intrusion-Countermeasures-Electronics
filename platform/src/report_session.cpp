// SPDX-License-Identifier: GPL-3.0-or-later
#include "report_session.h"

#include "ice/platform/windows_error.h"

#include <windows.h>
// These only work after windows.h.
#include <evntcons.h>
#include <evntrace.h>

#include <cstddef>
#include <optional>
#include <utility>
#include <vector>

namespace ice::platform {
namespace {

// The names of Microsoft for the kinds of reports that ICE gets.
constexpr GUID about_programs{
    0x3d6fa8d0, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
constexpr GUID about_code{
    0x2cb15d1d, 0x5fc1, 0x11d2, {0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18}};
constexpr GUID about_losses{
    0x6a399ae0, 0x4bc6, 0x4de9, {0x87, 0x0b, 0x36, 0x57, 0xf8, 0x94, 0x7e, 0x7e}};

constexpr GUID session_of_ice{
    0x1ceb1668, 0x3a0f, 0x4c6e, {0x9d, 0x51, 0x7a, 0x2c, 0x64, 0x0e, 0x58, 0xb3}};
constexpr GUID core_of_windows{
    0x9e814aad, 0x3204, 0x11d2, {0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39}};

// All processors share their buffers, and every buffer comes after a few milliseconds, even if
// there is still room in it. Without that, ICE would hear about a program up to a second later, and
// many attacks need less. docs/programs.md has the numbers.
constexpr ULONG in_milliseconds = 0x00000010; // EVENT_TRACE_USE_MS_FLUSH_TIMER
constexpr ULONG mode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE |
                       EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING | in_milliseconds;
constexpr ULONG longest_delay = 5;

// A report can have up to 64 KB, if somebody has built many folders in each other. Windows drops
// the ones that are larger than a buffer.
constexpr ULONG size_of_buffer = 128; // KB
constexpr ULONG fewest_buffers = 4;
constexpr ULONG most_buffers = 64;

// What Windows wants to know about a session. It has to be in one piece with the name.
class Properties {
public:
    explicit Properties(const std::wstring& name)
        : memory_((sizeof(EVENT_TRACE_PROPERTIES) + (name.size() + 1) * sizeof(wchar_t)) /
                      sizeof(std::max_align_t) +
                  1)
    {
        EVENT_TRACE_PROPERTIES& all = *get();
        all.Wnode.BufferSize = static_cast<ULONG>(memory_.size() * sizeof(std::max_align_t));
        all.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        all.Wnode.Guid = session_of_ice;
        all.Wnode.ClientContext = 1; // the most exact clock
        all.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    }

    [[nodiscard]] EVENT_TRACE_PROPERTIES* get() noexcept
    {
        return reinterpret_cast<EVENT_TRACE_PROPERTIES*>(memory_.data());
    }

private:
    std::vector<std::max_align_t> memory_;
};

void start_session(const std::wstring& name)
{
    const auto start = [&name] {
        Properties properties(name);
        EVENT_TRACE_PROPERTIES& all = *properties.get();
        all.LogFileMode = mode;
        all.BufferSize = size_of_buffer;
        all.MinimumBuffers = fewest_buffers;
        all.MaximumBuffers = most_buffers;
        all.FlushTimer = longest_delay;
        all.EnableFlags = EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_IMAGE_LOAD;
        TRACEHANDLE session = 0;
        return StartTraceW(&session, name.c_str(), &all);
    };
    ULONG code = start();
    if (code == ERROR_ALREADY_EXISTS) {
        end_report_session(name); // left from an ICE that has crashed
        code = start();
    }
    if (code != ERROR_SUCCESS) {
        throw WindowsError("Windows doesn't tell ICE which programs start", code);
    }
}

// Without this, Windows doesn't look at the right that this account has.
void use_right_for_reports()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) {
        return;
    }
    const UniqueHandle owner(token);
    TOKEN_PRIVILEGES rights{};
    rights.PrivilegeCount = 1;
    rights.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, right_for_reports, &rights.Privileges[0].Luid)) {
        AdjustTokenPrivileges(token, FALSE, &rights, 0, nullptr, nullptr);
    }
}

std::optional<ReportSession::Report::Kind> kind_of(const EVENT_HEADER& header)
{
    using Kind = ReportSession::Report::Kind;
    const int version = header.EventDescriptor.Version;
    const int what = header.EventDescriptor.Opcode;
    const bool is_known = (header.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
    if (is_known && version >= 4 && IsEqualGUID(header.ProviderId, about_programs)) {
        switch (what) {
        case EVENT_TRACE_TYPE_START:
            return Kind::program_started;
        case EVENT_TRACE_TYPE_END:
            return Kind::program_ended;
        case EVENT_TRACE_TYPE_DC_START:
            return Kind::program_was_running;
        default:
            return std::nullopt;
        }
    }
    if (is_known && version >= 3 && IsEqualGUID(header.ProviderId, about_code)) {
        switch (what) {
        case EVENT_TRACE_TYPE_LOAD:
            return Kind::code_loaded;
        case EVENT_TRACE_TYPE_DC_START:
            return Kind::code_was_loaded;
        default:
            return std::nullopt;
        }
    }
    if (IsEqualGUID(header.ProviderId, about_losses)) {
        return Kind::lost;
    }
    return std::nullopt;
}

} // namespace

ReportSession::ReportSession(std::wstring name, OnReport on_report)
    : name_(std::move(name)), on_report_(std::move(on_report)),
      has_ended_(CreateEventW(nullptr, TRUE, FALSE, nullptr))
{
    use_right_for_reports();
    start_session(name_);

    EVENT_TRACE_LOGFILEW session{};
    session.LoggerName = name_.data();
    session.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    session.EventRecordCallback = on_event;
    session.Context = this;
    listener_ = OpenTraceW(&session);
    if (listener_ == INVALID_PROCESSTRACE_HANDLE) {
        const DWORD code = GetLastError();
        end_report_session(name_);
        throw WindowsError("ICE can't listen to Windows", code);
    }
    thread_ = std::thread([this] {
        ProcessTrace(&listener_, 1, nullptr, nullptr); // until the session ends
        SetEvent(has_ended_.get());
    });
}

ReportSession::~ReportSession()
{
    end_report_session(name_);
    CloseTrace(listener_);
    thread_.join();
}

// Windows calls this for every report, on the thread from above.
void WINAPI ReportSession::on_event(_EVENT_RECORD* event)
{
    const EVENT_HEADER& header = event->EventHeader;
    if (const std::optional<Report::Kind> kind = kind_of(header)) {
        static_cast<const ReportSession*>(event->UserContext)
            ->on_report_({.kind = *kind,
                          .process = header.ProcessId,
                          .time = static_cast<std::uint64_t>(header.TimeStamp.QuadPart),
                          .contents = {static_cast<const std::uint8_t*>(event->UserData),
                                       event->UserDataLength}});
    }
}

void end_report_session(const std::wstring& name)
{
    Properties properties(name);
    ControlTraceW(0, name.c_str(), properties.get(), EVENT_TRACE_CONTROL_STOP);
}

const GUID& id_of_session()
{
    return session_of_ice;
}

const GUID& id_of_core()
{
    return core_of_windows;
}

} // namespace ice::platform
