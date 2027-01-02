// SPDX-License-Identifier: GPL-3.0-or-later
#include "running_program.h"

#include <windows.h>
// This one only works after windows.h.
#include <winternl.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace ice::platform {
namespace {

// The report and the program itself can have slightly different times. In steps of 100 nanoseconds.
constexpr std::uint64_t largest_difference = 1'000'000;

// What the program that has started this one gets to know as its exit code. In Windows, this number
// stands for a file with malware in it.
constexpr UINT exit_code = ERROR_VIRUS_INFECTED;

bool is_same(HANDLE process, const ProgramStarted& program)
{
    if (program.time != 0) {
        FILETIME start{};
        FILETIME ignored{};
        if (!GetProcessTimes(process, &start, &ignored, &ignored, &ignored)) {
            return false;
        }
        const std::uint64_t time =
            static_cast<std::uint64_t>(start.dwHighDateTime) << 32 | start.dwLowDateTime;
        return std::max(time, program.time) - std::min(time, program.time) <= largest_difference;
    }
    std::wstring file(32'768, L'\0');
    auto size = static_cast<DWORD>(file.size());
    return QueryFullProcessImageNameW(process, PROCESS_NAME_NATIVE, file.data(), &size) &&
           CompareStringOrdinal(file.data(), static_cast<int>(size),
                                std::wstring(program.file.begin(), program.file.end()).c_str(), -1,
                                TRUE) == CSTR_EQUAL;
}

} // namespace

std::optional<RunningProgram> RunningProgram::find(const ProgramStarted& program)
{
    // While this is open, Windows doesn't use the number again.
    UniqueHandle process(
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, program.process));
    if (!process.valid() || !is_same(process.get(), program)) {
        return std::nullopt;
    }
    return RunningProgram(std::move(process));
}

bool RunningProgram::is_over() const
{
    return WaitForSingleObject(process_.get(), 0) == WAIT_OBJECT_0;
}

std::wstring RunningProgram::command() const
{
    // Microsoft's list of these numbers ends before this one, but everybody uses it.
    constexpr auto command_line = static_cast<PROCESSINFOCLASS>(60);
    constexpr std::size_t longest = 70'000; // in bytes. A command has up to 32,767 letters
    std::vector<std::max_align_t> buffer(longest / sizeof(std::max_align_t));
    ULONG size = 0;
    if (NtQueryInformationProcess(process_.get(), command_line, buffer.data(),
                                  static_cast<ULONG>(buffer.size() * sizeof(std::max_align_t)),
                                  &size) < 0) {
        return {};
    }
    const auto& text = *reinterpret_cast<const UNICODE_STRING*>(buffer.data());
    return {text.Buffer, text.Length / sizeof(wchar_t)};
}

RunningProgram::End RunningProgram::end() const
{
    if (is_over()) {
        return End::was_over;
    }
    const UniqueHandle process(OpenProcess(PROCESS_TERMINATE, FALSE, GetProcessId(process_.get())));
    if (process.valid() && TerminateProcess(process.get(), exit_code)) {
        return End::done;
    }
    return is_over() ? End::was_over : End::not_allowed;
}

} // namespace ice::platform
