// SPDX-License-Identifier: GPL-3.0-or-later
//
// A harmless program that the tests start and end. It does nothing for two minutes.
#include <windows.h>

int main()
{
    Sleep(120'000);
    return 0;
}
