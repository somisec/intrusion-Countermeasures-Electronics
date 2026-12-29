// SPDX-License-Identifier: GPL-3.0-or-later
// Lists the programs that start together with Windows.

#include <windows.h>

#include <cstdlib>
#include <iostream>

#pragma comment(lib, "advapi32.lib")

int main()
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0,
                      KEY_READ, &key) == 0) {
        wchar_t name[256];
        for (DWORD i = 0, size = 256;
             RegEnumValueW(key, i, name, &size, nullptr, nullptr, nullptr, nullptr) == 0;
             ++i, size = 256)
            std::wcout << name << L'\n';
        RegCloseKey(key);
    }
    std::system("ipconfig");
}
