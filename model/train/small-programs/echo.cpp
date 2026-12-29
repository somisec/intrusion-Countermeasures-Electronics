// SPDX-License-Identifier: GPL-3.0-or-later
// A server that sends everything back.

#include <winsock2.h>

#include <windows.h>

#include <cstdio>

#pragma comment(lib, "ws2_32.lib")

int main()
{
    WSADATA d;
    WSAStartup(0x202, &d);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(7000);
    bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a);
    listen(s, 1);
    for (;;) {
        SOCKET c = accept(s, nullptr, nullptr);
        char text[1024];
        for (int n; (n = recv(c, text, sizeof text, 0)) > 0;) {
            std::printf("%d bytes\n", n);
            send(c, text, n, 0);
        }
        closesocket(c);
    }
}
