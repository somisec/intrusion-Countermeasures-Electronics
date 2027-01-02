// SPDX-License-Identifier: GPL-3.0-or-later
#include "ask_ice.h"

#include "accounts.h"
#include "script_pipe.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>

using ice::platform::belongs_to;
using ice::platform::largest_script;
using ice::platform::longest_name;
using ice::platform::ScriptAnswer;
using ice::platform::ScriptQuestion;
using ice::platform::TimedPipe;
using ice::platform::UniqueHandle;
using ice::platform::version_of_questions;

namespace {

// All times are in milliseconds.
constexpr ULONGLONG longest_wait = 5'000;  // for an answer. ICE itself gives up before that
constexpr ULONGLONG longest_queue = 1'000; // while ICE is busy with other programs
constexpr ULONGLONG time_without_questions = 60'000;

// No attack fits into ten letters. PowerShell alone has such a little script at every start.
constexpr ULONGLONG shortest_script = 20;

// From then on, ICE gets questions again.
std::atomic<ULONGLONG> next_question = 0;

template <typename Number> Number number_in(IAmsiStream& script, AMSI_ATTRIBUTE attribute)
{
    Number number{};
    ULONG size = 0;
    const HRESULT result = script.GetAttribute(attribute, sizeof(number),
                                               reinterpret_cast<unsigned char*>(&number), &size);
    return SUCCEEDED(result) && size == sizeof(number) ? number : Number{};
}

// Without the zero at its end. The text is empty if there is none, or if it's too long.
std::wstring text_in(IAmsiStream& script, AMSI_ATTRIBUTE attribute)
{
    ULONG size = 0;
    script.GetAttribute(attribute, 0, nullptr, &size); // only asks for the size, in bytes
    if (size < sizeof(wchar_t) || size > longest_name) {
        return {};
    }
    std::wstring text(size / sizeof(wchar_t), L'\0');
    if (FAILED(script.GetAttribute(attribute, size, reinterpret_cast<unsigned char*>(text.data()),
                                   &size))) {
        return {};
    }
    return text.c_str();
}

// Gives an invalid handle if ICE doesn't run, or if it's too busy.
UniqueHandle connect_to_ice(const std::wstring& user)
{
    const std::wstring name = ice::platform::script_pipe_of(user);
    const ULONGLONG deadline = GetTickCount64() + longest_queue;
    while (true) {
        // This program can belong to an administrator, and ICE doesn't. With the last flag,
        // nobody at the other end can do anything in the name of this program.
        UniqueHandle pipe(CreateFileW(
            name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr));
        if (pipe.valid()) {
            return pipe;
        }
        const ULONGLONG now = GetTickCount64();
        if (GetLastError() != ERROR_PIPE_BUSY || now >= deadline ||
            !WaitNamedPipeW(name.c_str(), static_cast<DWORD>(deadline - now))) {
            return UniqueHandle(nullptr);
        }
    }
}

bool send_script(TimedPipe& ice, IAmsiStream& script, std::uint32_t size)
{
    // Mostly, the program has all of it in one piece.
    if (const auto* const all =
            number_in<const std::byte*>(script, AMSI_ATTRIBUTE_CONTENT_ADDRESS)) {
        return ice.write(all, size);
    }
    std::array<unsigned char, 4096> piece;
    for (std::uint32_t done = 0; done < size;) {
        ULONG count = 0;
        const ULONG next = std::min(size - done, static_cast<std::uint32_t>(piece.size()));
        if (FAILED(script.Read(done, next, piece.data(), &count)) || count == 0 || count > next ||
            !ice.write(piece.data(), count)) {
            return false;
        }
        done += count;
    }
    return true;
}

// Gives false if something went wrong.
bool ask(TimedPipe& ice, IAmsiStream& script, ULONGLONG size, ScriptAnswer& answer)
{
    const std::wstring program = text_in(script, AMSI_ATTRIBUTE_APP_NAME);
    const std::wstring name = text_in(script, AMSI_ATTRIBUTE_CONTENT_NAME);
    const auto bytes_of = [](const std::wstring& text) {
        return static_cast<std::uint32_t>(text.size() * sizeof(wchar_t));
    };
    const ScriptQuestion question{
        .size_of_program = bytes_of(program),
        .size_of_name = bytes_of(name),
        .size_of_script = static_cast<std::uint32_t>(std::min<ULONGLONG>(size, largest_script)),
        .is_cut = size > largest_script ? 1U : 0U};
    return ice.write(&version_of_questions, sizeof(version_of_questions)) &&
           ice.write(&question, sizeof(question)) &&
           ice.write(program.data(), question.size_of_program) &&
           ice.write(name.data(), question.size_of_name) &&
           send_script(ice, script, question.size_of_script) && ice.read(&answer, sizeof(answer));
}

} // namespace

bool should_block(IAmsiStream& script)
{
    const ULONGLONG size = number_in<ULONGLONG>(script, AMSI_ATTRIBUTE_CONTENT_SIZE);
    if (size <= shortest_script || GetTickCount64() < next_question) {
        return false;
    }
    const std::wstring user = ice::platform::id_of_this_user();
    UniqueHandle pipe = connect_to_ice(user);
    if (!pipe.valid() || !belongs_to(user, pipe.get())) {
        return false;
    }
    TimedPipe ice(std::move(pipe), GetTickCount64() + longest_wait);
    ScriptAnswer answer = ScriptAnswer::go_on;
    if (!ask(ice, script, size, answer)) {
        if (ice.is_too_late()) {
            next_question = GetTickCount64() + time_without_questions;
        }
        return false;
    }
    return answer == ScriptAnswer::block;
}
