// SPDX-License-Identifier: GPL-3.0-or-later
//
// What can a file do that has taken over the worker? test_worker.cpp pretends that this has
// happened, and tries everything that an attacker could want.
#include "ice/platform/file_scan.h"
#include "ice/platform/scan_worker.h"
#include "ice/platform/text.h"

#include "temp_folder.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <winsock2.h>

#include <windows.h>

#include <userenv.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cwctype>
#include <filesystem>
#include <format>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using ice::platform::to_utf8;

// A place on this PC that another program could connect to.
class Server {
public:
    Server()
    {
        WSADATA data{};
        EXPECT_EQ(WSAStartup(MAKEWORD(2, 2), &data), 0);
        socket_ = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int size = sizeof(address);
        EXPECT_EQ(bind(socket_, reinterpret_cast<const sockaddr*>(&address), size), 0);
        EXPECT_EQ(listen(socket_, 5), 0);
        EXPECT_EQ(getsockname(socket_, reinterpret_cast<sockaddr*>(&address), &size), 0);
        port_ = ntohs(address.sin_port);
    }
    ~Server()
    {
        closesocket(socket_);
        WSACleanup();
    }
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
    SOCKET socket_ = INVALID_SOCKET;
    std::uint16_t port_ = 0;
};

// Such as 26100 for Windows 11, version 24H2.
int number_of_windows()
{
    std::array<wchar_t, 32> number{};
    DWORD size = sizeof(number);
    RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                 L"CurrentBuildNumber", RRF_RT_REG_SZ, nullptr, number.data(), &size);
    return std::stoi(number.data());
}

class Sandbox : public TempFolder {
protected:
    static constexpr std::size_t number_of_attempts = 25;

    // Gives what came of every attempt: "worked", or the error from Windows.
    [[nodiscard]] std::map<std::string, std::string> try_to_escape(bool sandbox) const
    {
        const std::wstring pipe = std::format(L"\\\\.\\pipe\\ICE-test-{}", GetCurrentProcessId());
        const HANDLE pipe_handle =
            CreateNamedPipeW(pipe.c_str(), PIPE_ACCESS_DUPLEX, 0, 1, 100, 100, 0, nullptr);
        EXPECT_NE(pipe_handle, INVALID_HANDLE_VALUE);
        const Server server;
        std::array<wchar_t, MAX_PATH> system{};
        GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size()));
        const std::filesystem::path dll = in_folder(L"plugin.dll");
        std::filesystem::copy_file(std::wstring(system.data()) + L"\\version.dll", dll,
                                   std::filesystem::copy_options::overwrite_existing);
        const std::string orders = std::format("escape\n{}\n{}\n{}\n{}\n{}\n{}",
                                               to_utf8(write(L"secret.txt", "a secret").native()),
                                               to_utf8(folder().native()), to_utf8(dll.native()),
                                               to_utf8(pipe), GetCurrentProcessId(), server.port());

        ice::platform::WorkerSettings settings = obedient_worker();
        settings.sandbox = sandbox;
        ice::platform::ScanWorkers workers(settings);
        const ice::Knowledge knowledge;
        const ice::ScanResult result =
            ice::platform::FileScanner(knowledge, workers).scan(write(L"orders.txt", orders));
        CloseHandle(pipe_handle);

        // Every reason looks like this: "worked (read a file of the user)"
        std::map<std::string, std::string> attempts;
        for (const ice::Reason& reason : result.reasons()) {
            const std::size_t bracket = reason.detail.find(" (");
            attempts.emplace(reason.detail.substr(bracket + 2, reason.detail.size() - bracket - 3),
                             reason.detail.substr(0, bracket));
        }
        return attempts;
    }
};

// Without this test, a mistake in an attempt would look like a good sandbox.
TEST_F(Sandbox, IsTheOnlyThingThatStopsAnAttacker)
{
    // The worker only gets the right to read its file, and it can never start a program.
    const std::set<std::string> always_refused{"change the file", "shorten the file",
                                               "start a program"};

    const std::map<std::string, std::string> attempts = try_to_escape(false);
    EXPECT_EQ(attempts.size(), number_of_attempts);
    for (const auto& [attempt, outcome] : attempts) {
        if (on_wine() &&
            (attempt == "start a program" || attempt == "send a command to the file system")) {
            continue; // Wine is different here
        }
        EXPECT_EQ(outcome == "worked", !always_refused.contains(attempt))
            << attempt << ": " << outcome;
    }
}

TEST_F(Sandbox, RefusesEverythingThatAnAttackerWouldWant)
{
    if (on_wine()) {
        GTEST_SKIP() << "Wine has no sandbox";
    }
    const std::map<std::string, std::string> attempts = try_to_escape(true);
    EXPECT_EQ(attempts.size(), number_of_attempts);
    for (const auto& [attempt, outcome] : attempts) {
        std::cout << "  " << attempt << ": " << outcome << '\n';
        if (attempt == "send a command to the file system" && number_of_windows() < 26100) {
            continue; // an older Windows can't refuse that
        }
        EXPECT_NE(outcome, "worked") << attempt;
    }
}

// Windows remembers every sandbox, with a folder and an entry in the registry. This gives the
// names of those that belong to ICE.
std::vector<std::wstring> sandboxes_that_windows_knows()
{
    std::vector<std::wstring> names;
    const auto add = [&names](std::wstring name) {
        std::ranges::transform(name, name.begin(), towlower);
        if (name.starts_with(L"ice.")) {
            names.push_back(std::move(name));
        }
    };

    std::array<wchar_t, 1000> local{};
    EXPECT_NE(GetEnvironmentVariableW(L"LOCALAPPDATA", local.data(), 1000), 0U);
    std::error_code ignored; // without any apps, there is no such folder
    for (const auto& entry :
         std::filesystem::directory_iterator(std::wstring(local.data()) + L"\\Packages", ignored)) {
        add(entry.path().filename().wstring());
    }

    HKEY list = nullptr;
    constexpr wchar_t mappings[] = LR"(Software\Classes\Local Settings\Software\Microsoft\Windows)"
                                   LR"(\CurrentVersion\AppContainer\Mappings)";
    if (RegOpenKeyExW(HKEY_CURRENT_USER, mappings, 0, KEY_READ, &list) == ERROR_SUCCESS) {
        std::array<wchar_t, 256> key{};
        for (DWORD i = 0; RegEnumKeyW(list, i, key.data(), 256) == ERROR_SUCCESS; ++i) {
            std::array<wchar_t, 256> name{};
            DWORD size = sizeof(name);
            RegGetValueW(list, key.data(), L"Moniker", RRF_RT_REG_SZ, nullptr, name.data(), &size);
            add(name.data());
        }
        RegCloseKey(list);
    }
    return names;
}

// ICE starts many of them, so it has to clean up.
TEST_F(Sandbox, LeavesNothingBehind)
{
    if (on_wine()) {
        GTEST_SKIP() << "Wine has no sandbox";
    }
    // First of all, this test has to know what to look for.
    PSID id = nullptr;
    ASSERT_GE(CreateAppContainerProfile(L"ICE.test", L"ICE", L"ICE", nullptr, 0, &id), 0);
    FreeSid(id);
    EXPECT_EQ(sandboxes_that_windows_knows(),
              (std::vector<std::wstring>{L"ice.test", L"ice.test"}));
    ASSERT_GE(DeleteAppContainerProfile(L"ICE.test"), 0);

    ice::platform::ScanWorkers workers(worker_with_rules());
    const std::shared_ptr<ice::platform::ScanWorker> running = workers.shared();
    EXPECT_EQ(sandboxes_that_windows_knows(), std::vector<std::wstring>());
}

} // namespace
