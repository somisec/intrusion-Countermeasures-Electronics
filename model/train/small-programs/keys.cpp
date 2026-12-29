// SPDX-License-Identifier: GPL-3.0-or-later
// Moves a ball through the terminal with the arrow keys.

#include <windows.h>

#include <iostream>

#pragma comment(lib, "user32.lib")

int main()
{
    int x = 10;
    while (!(GetAsyncKeyState(VK_ESCAPE) & 1)) {
        if (GetAsyncKeyState(VK_LEFT) & 1)
            --x;
        if (GetAsyncKeyState(VK_RIGHT) & 1)
            ++x;
        SetConsoleCursorPosition(GetStdHandle(STD_OUTPUT_HANDLE), {static_cast<SHORT>(x), 5});
        std::cout << " O ";
        Sleep(20);
    }
}
