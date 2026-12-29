// SPDX-License-Identifier: GPL-3.0-or-later
// Looks for open ports on this PC.

#include <winsock2.h>
#include <ws2tcpip.h>

#include <iostream>
#include <string>

#pragma comment(lib, "ws2_32.lib")

int main(int argc, char** argv)
{
    WSADATA data;
    WSAStartup(MAKEWORD(2, 2), &data);
    for (int port = 1; port < 1024; ++port) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in to{};
        to.sin_family = AF_INET;
        to.sin_port = htons(static_cast<u_short>(port));
        inet_pton(AF_INET, argc > 1 ? argv[1] : "127.0.0.1", &to.sin_addr);
        if (connect(s, reinterpret_cast<sockaddr*>(&to), sizeof to) == 0)
            std::cout << port << " is open\n";
        closesocket(s);
    }
    WSACleanup();
}
