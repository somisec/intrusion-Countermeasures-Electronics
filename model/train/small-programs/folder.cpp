// SPDX-License-Identifier: GPL-3.0-or-later
// Shows the files in a folder, and opens one of them after a double-click.

#include <windows.h>

#include <shellapi.h>

#include <string>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")

HWND list;
std::wstring folder;

void show_files()
{
    WIN32_FIND_DATAW found;
    HANDLE search = FindFirstFileW((folder + L"\\*").c_str(), &found);
    if (search == INVALID_HANDLE_VALUE)
        return;
    do {
        SendMessageW(list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(found.cFileName));
    } while (FindNextFileW(search, &found));
    FindClose(search);
}

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_CREATE) {
        list = CreateWindowW(L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_STANDARD, 0,
                             0, 0, 0, w, reinterpret_cast<HMENU>(1), nullptr, nullptr);
        show_files();
        return 0;
    }
    if (m == WM_SIZE) {
        MoveWindow(list, 0, 0, LOWORD(b), HIWORD(b), TRUE);
        return 0;
    }
    if (m == WM_COMMAND && HIWORD(a) == LBN_DBLCLK) {
        wchar_t name[MAX_PATH];
        const LRESULT place = SendMessageW(list, LB_GETCURSEL, 0, 0);
        SendMessageW(list, LB_GETTEXT, static_cast<WPARAM>(place), reinterpret_cast<LPARAM>(name));
        ShellExecuteW(w, L"open", (folder + L"\\" + name).c_str(), nullptr, nullptr, SW_SHOW);
        return 0;
    }
    if (m == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, a, b);
}

int WINAPI wWinMain(HINSTANCE i, HINSTANCE, PWSTR command, int show)
{
    wchar_t here[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, here);
    folder = *command ? command : here;
    WNDCLASSW c{};
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = L"folder";
    RegisterClassW(&c);
    ShowWindow(CreateWindowW(L"folder", folder.c_str(), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, 0, 400,
                             500, nullptr, nullptr, i, nullptr),
               show);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}
