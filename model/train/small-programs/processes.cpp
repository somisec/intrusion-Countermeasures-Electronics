// SPDX-License-Identifier: GPL-3.0-or-later
// Lists all programs that are running, and can end one of them.

#include <windows.h>

#include <tlhelp32.h>

#include <iostream>

int main(int argc, char** argv)
{
    HANDLE all = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W one{sizeof one};
    for (BOOL ok = Process32FirstW(all, &one); ok; ok = Process32NextW(all, &one)) {
        std::wcout << one.th32ProcessID << L' ' << one.szExeFile << L'\n';
        if (argc > 1 && one.th32ProcessID == static_cast<DWORD>(atoi(argv[1]))) {
            HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, one.th32ProcessID);
            TerminateProcess(p, 1);
            CloseHandle(p);
        }
    }
    CloseHandle(all);
}
