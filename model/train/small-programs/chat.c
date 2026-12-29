/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Sends every line to a server, and prints its answer. It fits together with echo.cpp. */

#include <winsock2.h>

#include <stdio.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")

int main(int argc, char** argv)
{
    WSADATA data;
    SOCKET s;
    struct sockaddr_in to;
    char line[512];
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
        return 1;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(7777);
    to.sin_addr.s_addr = inet_addr(argc > 1 ? argv[1] : "127.0.0.1");
    if (connect(s, (struct sockaddr*)&to, sizeof to) != 0) {
        printf("can't connect: %d\n", WSAGetLastError());
        return 1;
    }
    while (fgets(line, sizeof line, stdin) != NULL) {
        int size = send(s, line, (int)strlen(line), 0);
        size = size > 0 ? recv(s, line, sizeof line - 1, 0) : 0;
        if (size <= 0)
            break;
        line[size] = '\0';
        printf("> %s", line);
    }
    closesocket(s);
    WSACleanup();
    return 0;
}
