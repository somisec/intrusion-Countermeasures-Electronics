// SPDX-License-Identifier: GPL-3.0-or-later
// Sits next to the clock, and says every hour that it's time for a break.

#include <windows.h>

#include <shellapi.h>

#include <cwchar>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")

const UINT from_icon = WM_APP + 1;
NOTIFYICONDATAW icon{};

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    switch (m) {
    case WM_CREATE:
        icon.cbSize = sizeof icon;
        icon.hWnd = w;
        icon.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        icon.uCallbackMessage = from_icon;
        icon.hIcon = LoadIcon(nullptr, IDI_INFORMATION);
        std::wcscpy(icon.szTip, L"Reminder");
        Shell_NotifyIconW(NIM_ADD, &icon);
        SetTimer(w, 1, 60 * 60 * 1000, nullptr);
        return 0;
    case WM_TIMER:
        icon.uFlags = NIF_INFO;
        std::wcscpy(icon.szInfoTitle, L"Time for a break");
        std::wcscpy(icon.szInfo, L"Stand up and look out of the window.");
        Shell_NotifyIconW(NIM_MODIFY, &icon);
        return 0;
    case from_icon:
        if (b == WM_RBUTTONUP)
            DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        Shell_NotifyIconW(NIM_DELETE, &icon);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, a, b);
}

int WINAPI wWinMain(HINSTANCE i, HINSTANCE, PWSTR, int)
{
    WNDCLASSW c{};
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = L"reminder";
    RegisterClassW(&c);
    CreateWindowW(L"reminder", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, i, nullptr);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0))
        DispatchMessageW(&m);
    return 0;
}
