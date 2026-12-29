// SPDX-License-Identifier: GPL-3.0-or-later
// This one becomes a library, with functions for other programs.

#include <windows.h>

#include <cmath>
#include <cstring>

extern "C" {

__declspec(dllexport) double area_of_circle(double radius)
{
    return 3.14159265358979 * radius * radius;
}
__declspec(dllexport) int greatest_common_divisor(int a, int b)
{
    return b == 0 ? std::abs(a) : greatest_common_divisor(b, a % b);
}
__declspec(dllexport) void turn_around(char* text)
{
    for (size_t i = 0, j = std::strlen(text); i + 1 < j; ++i) {
        --j;
        const char c = text[i];
        text[i] = text[j];
        text[j] = c;
    }
}
}

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID)
{
    return TRUE;
}
