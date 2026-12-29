// SPDX-License-Identifier: GPL-3.0-or-later
// Prints a page from the internet.

#include <windows.h>

#include <winhttp.h>

#include <iostream>
#include <string>

#pragma comment(lib, "winhttp.lib")

int main()
{
    HINTERNET s = WinHttpOpen(L"example", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
    HINTERNET c = WinHttpConnect(s, L"example.com", 443, 0);
    HINTERNET r =
        WinHttpOpenRequest(c, L"GET", L"/", nullptr, nullptr, nullptr, WINHTTP_FLAG_SECURE);
    if (WinHttpSendRequest(r, nullptr, 0, nullptr, 0, 0, 0) && WinHttpReceiveResponse(r, nullptr)) {
        char text[4096];
        DWORD count = 0;
        while (WinHttpReadData(r, text, sizeof text, &count) && count)
            std::cout.write(text, count);
    }
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}
