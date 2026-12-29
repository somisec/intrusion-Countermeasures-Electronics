// SPDX-License-Identifier: GPL-3.0-or-later
// Says which of the well-known ports are open on this PC.

#include <winsock2.h>

#include <ws2tcpip.h>

#include <atomic>
#include <iostream>
#include <map>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

bool is_open(unsigned short port)
{
    const SOCKET connection = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const bool ok = connect(connection, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0;
    closesocket(connection);
    return ok;
}

int main()
{
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        return 1;
    }
    const std::map<unsigned short, std::string> names{
        {22, "SSH"}, {80, "HTTP"}, {135, "RPC"}, {445, "SMB"}, {3389, "remote desktop"}};
    std::atomic<int> count = 0;
    std::vector<std::thread> threads;
    for (const auto& [port, name] : names) {
        threads.emplace_back([port = port, &count] { count += is_open(port) ? 1 : 0; });
    }
    for (std::thread& thread : threads) {
        thread.join();
    }
    std::cout << count << " of " << names.size() << " ports are open.\n";
    WSACleanup();
}
