// SPDX-License-Identifier: GPL-3.0-or-later
// Only shows a message. It's the smallest program with a window.

#include <windows.h>

#pragma comment(lib, "user32.lib")

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    if (MessageBoxW(nullptr, L"Do you like C++?", L"A question", MB_YESNO | MB_ICONQUESTION) ==
        IDYES) {
        MessageBoxW(nullptr, L"Me too!", L"Good", MB_OK);
    }
    return 0;
}
