// SPDX-License-Identifier: GPL-3.0-or-later
// Shows which programs are running, and how much memory they need.

#include <windows.h>

#include <psapi.h>
#include <tlhelp32.h>

#include <iomanip>
#include <iostream>

#pragma comment(lib, "psapi.lib")

int main()
{
    const HANDLE programs = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W program{};
    program.dwSize = sizeof program;
    for (BOOL ok = Process32FirstW(programs, &program); ok;
         ok = Process32NextW(programs, &program)) {
        PROCESS_MEMORY_COUNTERS memory{};
        const HANDLE process =
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, program.th32ProcessID);
        if (process != nullptr) {
            GetProcessMemoryInfo(process, &memory, sizeof memory);
            CloseHandle(process);
        }
        std::wcout << std::setw(8) << program.th32ProcessID << std::setw(8)
                   << memory.WorkingSetSize / 1024 / 1024 << L" MB  " << program.szExeFile << L'\n';
    }
    CloseHandle(programs);
}
