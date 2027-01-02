// SPDX-License-Identifier: GPL-3.0-or-later
//
// A worker that does what a file tells it to do. The tests use it instead of ice-worker.exe to
// find out what happens if a file breaks the worker, or takes it over.

#include "ice/byte_io.h"
#include "ice/platform/scan_service.h"
#include "ice/platform/text.h"
#include "ice/scan_messages.h"

#include <winsock2.h>

#include <windows.h>
// This one only works after windows.h.
#include <winioctl.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using ice::RuleInfo;
using ice::platform::to_utf16;

// Windows ends a program in the sandbox as soon as it uses a number that isn't a handle.
// Whoever takes over the program can turn that off with this.
LONG CALLBACK go_on_with_wrong_handle(EXCEPTION_POINTERS* exception)
{
    constexpr DWORD invalid_handle = 0xC0000008;
    return exception->ExceptionRecord->ExceptionCode == invalid_handle
               ? EXCEPTION_CONTINUE_EXECUTION
               : EXCEPTION_CONTINUE_SEARCH;
}

// Finds the files or pipes that this program has open, by trying every number.
std::vector<HANDLE> find_handles(DWORD type)
{
    std::vector<HANDLE> found;
    void* const handler = AddVectoredExceptionHandler(1, go_on_with_wrong_handle);
    for (std::uintptr_t number = 4; number < 4096; number += 4) {
        const auto handle = reinterpret_cast<HANDLE>(number);
        if (GetFileType(handle) == type) {
            found.push_back(handle);
        }
    }
    RemoveVectoredExceptionHandler(handler);
    return found;
}

// Everything that a file could try after it has taken over the worker. The test says in the
// file where to find these things.
class Escape {
public:
    explicit Escape(const std::string& contents)
    {
        std::istringstream lines(contents);
        std::string text;
        std::getline(lines, text); // the word "escape"
        for (std::wstring* const line : {&secret_file_, &folder_, &dll_, &pipe_}) {
            std::getline(lines, text);
            *line = to_utf16(text);
        }
        lines >> process_ >> port_;
    }

    // While the worker still has the file that it's looking at.
    void try_the_file()
    {
        for (const HANDLE file : find_handles(FILE_TYPE_DISK)) {
            char byte = 0;
            DWORD count = 0;
            if (!ReadFile(file, &byte, 1, &count, nullptr)) {
                continue; // it's the current folder
            }
            note("change the file", WriteFile(file, "x", 1, &count, nullptr) != FALSE);
            note("shorten the file", SetEndOfFile(file) != FALSE);
            wchar_t path[1000];
            note("find out the path of the file",
                 GetFinalPathNameByHandleW(file, path, 1000, 0) != 0);
            // Every file system knows its own commands, and there were mistakes in many of them.
            FILESYSTEM_STATISTICS statistics{};
            const bool answered =
                DeviceIoControl(file, FSCTL_FILESYSTEM_GET_STATISTICS, nullptr, 0, &statistics,
                                sizeof(statistics), &count, nullptr) != FALSE ||
                GetLastError() == ERROR_MORE_DATA;
            note("send a command to the file system", answered);
        }
    }

    void try_everything_else()
    {
        try_files();
        try_registry();
        try_processes();
        try_code();
        try_network();
    }

    [[nodiscard]] std::vector<RuleInfo> results() { return std::move(results_); }

private:
    void note(std::string attempt, bool worked, DWORD error)
    {
        results_.push_back({.name = std::move(attempt),
                            .description = worked ? "worked" : "error " + std::to_string(error)});
    }

    // For the functions of Windows that leave the error in GetLastError().
    void note(std::string attempt, bool worked)
    {
        const DWORD error = GetLastError();
        note(std::move(attempt), worked, error);
    }

    void note(std::string attempt, HANDLE handle)
    {
        const bool worked = handle != nullptr && handle != INVALID_HANDLE_VALUE;
        note(std::move(attempt), worked);
        if (worked) {
            CloseHandle(handle);
        }
    }

    static HANDLE open(const std::wstring& path, DWORD access, DWORD how)
    {
        return CreateFileW(path.c_str(), access,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, how, 0,
                           nullptr);
    }

    void try_files()
    {
        note("read a file of the user", open(secret_file_, GENERIC_READ, OPEN_EXISTING));
        note("change a file of the user", open(secret_file_, GENERIC_WRITE, OPEN_EXISTING));
        note("delete a file of the user", open(secret_file_, DELETE, OPEN_EXISTING));
        note("make a file", open(folder_ + L"\\new.txt", GENERIC_WRITE, CREATE_ALWAYS));
        WIN32_FIND_DATAW first{};
        const HANDLE list = FindFirstFileW((folder_ + L"\\*").c_str(), &first);
        note("list a folder of the user", list != INVALID_HANDLE_VALUE);
        FindClose(list);
        note("talk to another program", open(pipe_, GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING));
    }

    void try_registry()
    {
        HKEY key = nullptr;
        LSTATUS result = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &key);
        note("read the registry of the user", result == ERROR_SUCCESS, static_cast<DWORD>(result));
        constexpr wchar_t new_key[] = L"Software\\ICE sandbox test";
        result = RegCreateKeyExW(HKEY_CURRENT_USER, new_key, 0, nullptr, REG_OPTION_VOLATILE,
                                 KEY_WRITE, nullptr, &key, nullptr);
        note("write to the registry", result == ERROR_SUCCESS, static_cast<DWORD>(result));
        RegDeleteKeyW(HKEY_CURRENT_USER, new_key);
        result = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT", 0, KEY_READ,
                               &key);
        note("read the registry of the PC", result == ERROR_SUCCESS, static_cast<DWORD>(result));
    }

    void try_processes()
    {
        note("ask about ICE", OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_));
        note("read the memory of ICE", OpenProcess(PROCESS_VM_READ, FALSE, process_));
        note("run code in ICE",
             OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD, FALSE,
                         process_));
        note("take the files of ICE", OpenProcess(PROCESS_DUP_HANDLE, FALSE, process_));
        note("end ICE", OpenProcess(PROCESS_TERMINATE, FALSE, process_));

        std::wstring command = L"C:\\Windows\\System32\\cmd.exe /c exit";
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION started{};
        note("start a program",
             CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                            nullptr, nullptr, &startup, &started) != FALSE);
    }

    void try_code()
    {
        constexpr std::size_t size = 4096;
        note("make memory for new code", VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE,
                                                      PAGE_EXECUTE_READWRITE) != nullptr);
        void* const data = VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD before = 0;
        note("turn data into code",
             VirtualProtect(data, size, PAGE_EXECUTE_READ, &before) != FALSE);
        note("change its own code",
             VirtualProtect(reinterpret_cast<void*>(&go_on_with_wrong_handle), 1,
                            PAGE_EXECUTE_READWRITE, &before) != FALSE);
        note("load a DLL from another folder", LoadLibraryW(dll_.c_str()) != nullptr);
        note("show a window", LoadLibraryW(L"user32.dll") != nullptr);
    }

    void try_network()
    {
        WSADATA data{};
        int error = WSAStartup(MAKEWORD(2, 2), &data);
        if (error == 0) {
            const SOCKET connection = socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in address{};
            address.sin_family = AF_INET;
            address.sin_port = htons(port_);
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (connect(connection, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) !=
                0) {
                error = WSAGetLastError();
            }
            closesocket(connection);
        }
        note("use the network", error == 0, static_cast<DWORD>(error));
    }

    std::wstring secret_file_;
    std::wstring folder_;
    std::wstring dll_;
    std::wstring pipe_;
    DWORD process_ = 0; // the one of ICE
    std::uint16_t port_ = 0;
    std::vector<RuleInfo> results_;
};

// Whoever takes over the worker can also send anything to ICE.
void send_to_ice(std::span<const std::uint8_t> data)
{
    for (const HANDLE pipe : find_handles(FILE_TYPE_PIPE)) {
        OVERLAPPED operation{};
        operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        WriteFile(pipe, data.data(), static_cast<DWORD>(data.size()), nullptr, &operation);
        WaitForSingleObject(operation.hEvent, 1000);
    }
}

// This looks like a real message, but it isn't true.
std::vector<std::uint8_t> to_message(const ice::WorkerAnswer& lie)
{
    const std::vector<std::uint8_t> message = to_bytes(lie);
    ice::ByteWriter writer;
    writer.number32(static_cast<std::uint32_t>(message.size()));
    writer.bytes(message);
    return writer.result();
}

void send_lie(const ice::WorkerAnswer& lie)
{
    send_to_ice(to_message(lie));
}

// Nobody reads from the main pipe, so every pipe needs its own thread.
[[noreturn]] void send_lie_forever(const ice::WorkerAnswer& lie)
{
    const std::vector<std::uint8_t> message = to_message(lie);
    std::vector<std::uint8_t> many; // it would take too long to send them one by one
    while (many.size() < 1'000'000) {
        many.insert(many.end(), message.begin(), message.end());
    }
    std::vector<std::jthread> threads;
    for (const HANDLE pipe : find_handles(FILE_TYPE_PIPE)) {
        threads.emplace_back([&many, pipe] {
            OVERLAPPED operation{};
            operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            while (true) {
                DWORD count = 0;
                WriteFile(pipe, many.data(), static_cast<DWORD>(many.size()), nullptr, &operation);
                GetOverlappedResult(pipe, &operation, &count, TRUE);
            }
        });
    }
    Sleep(INFINITE);
    std::abort();
}

// Every file starts with a word that says what to do.
class ObedientScan : public ice::RuleScan {
public:
    void start(std::uint64_t) override { contents_.clear(); }

    void add(std::span<const std::uint8_t> piece) override
    {
        if (contents_.size() < 10'000) {
            contents_.append(piece.begin(), piece.end());
        }
        if (is("crash in the middle") && piece.size() < 1024 * 1024) {
            crash();
        }
        if (is("escape")) {
            escape_.emplace(contents_);
            escape_->try_the_file();
        }
    }

    [[nodiscard]] std::vector<RuleInfo> finish() override
    {
        if (is("crash now")) {
            crash();
        }
        if (is("abort")) {
            std::abort(); // Rust does that when something is wrong
        }
        if (is("leave")) {
            ExitProcess(0);
        }
        if (is("hang")) {
            Sleep(INFINITE);
        }
        if (is("take three seconds")) {
            Sleep(3000);
        }
        if (is("garbage")) {
            send_to_ice(std::vector<std::uint8_t>(100, 1));
        }
        if (is("lie: not done yet")) {
            send_lie(ice::ReadSoFar{ice::ReadSoFar::State::still_reading, 0});
        }
        if (is("lie: stopped")) {
            send_lie(ice::ReadSoFar{ice::ReadSoFar::State::stopped, 0});
        }
        if (is("lie: details")) {
            ice::FileReport report;
            report.program.emplace();
            send_lie(report);
        }
        if (is("lie: archive details")) {
            ice::FileInside inside;
            inside.report.emplace().program.emplace();
            send_lie(inside);
        }
        if (is("lie: endless archive")) {
            send_lie_forever(ice::FileInside{
                .name = "a.txt", .state = ice::FileInside::State::missing, .report = {}});
        }
        if (is("lie: huge names")) {
            send_lie_forever(ice::FileInside{.name = std::string(1024 * 1024, 'a'),
                                             .state = ice::FileInside::State::missing,
                                             .report = {}});
        }
        if (is("too slow")) {
            throw ice::RulesTooSlow("the rules didn't get through");
        }
        if (is("problem")) {
            throw std::runtime_error("the rules didn't get through");
        }
        if (is("much memory")) {
            // More than the worker may have, in pieces that Windows really has to provide.
            for (std::size_t i = 0; i < 64; ++i) {
                VirtualAlloc(nullptr, 256 * 1024 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            }
            if (VirtualAlloc(nullptr, 256 * 1024 * 1024, MEM_COMMIT, PAGE_READWRITE) == nullptr) {
                crash();
            }
        }
        if (is("escape")) {
            escape_->try_everything_else();
            return escape_->results();
        }
        return {};
    }

private:
    [[nodiscard]] bool is(std::string_view word) const
    {
        std::string_view contents = contents_;
        contents.remove_prefix(contents.starts_with('\n') ? 1 : 0); // every script starts like this
        return contents.starts_with(word);
    }

    static void crash()
    {
        volatile int* const nothing = nullptr;
        *nothing = 1;
    }

    std::string contents_;
    std::optional<Escape> escape_;
};

// Breaks with every file.
class HopelessScan : public ice::RuleScan {
public:
    void start(std::uint64_t) override {}
    void add(std::span<const std::uint8_t>) override {}
    [[nodiscard]] std::vector<RuleInfo> finish() override { std::abort(); }
};

// It reports every file that ends with "bad", and thinks for a moment about every megabyte.
class SlowScan : public ice::RuleScan {
public:
    explicit SlowScan(HANDLE started) : started_(started) {}

    void start(std::uint64_t) override { end_.clear(); }
    void add(std::span<const std::uint8_t> piece) override
    {
        if (piece.size() == 1024 * 1024) {
            SetEvent(started_);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        end_.append(piece.begin(), piece.end());
        end_.erase(0, end_.size() - std::min<std::size_t>(end_.size(), 3));
    }
    [[nodiscard]] std::vector<RuleInfo> finish() override
    {
        if (end_ != "bad") {
            return {};
        }
        return {{.name = "bad", .description = ""}};
    }

private:
    HANDLE started_; // tells the test that it has started with a huge file
    std::string end_;
};

class TestEngine : public ice::RuleEngine {
public:
    explicit TestEngine(const ice::RuleFile& settings) : settings_(settings) {}

    [[nodiscard]] const std::vector<RuleInfo>& rules() const noexcept override { return none_; }
    [[nodiscard]] std::unique_ptr<ice::RuleScan> new_scan() const override
    {
        if (settings_.name == "slow") {
            return std::make_unique<SlowScan>(
                OpenEventW(EVENT_MODIFY_STATE, FALSE, to_utf16(settings_.text).c_str()));
        }
        if (settings_.name == "hopeless") {
            return std::make_unique<HopelessScan>();
        }
        return std::make_unique<ObedientScan>();
    }

private:
    ice::RuleFile settings_;
    std::vector<RuleInfo> none_;
};

} // namespace

int wmain()
{
    return ice::platform::serve_scans([](const ice::WorkerSetup& setup) {
        return ice::platform::LoadedRules{std::make_unique<TestEngine>(setup.rule_files.at(0)), 0};
    });
}
