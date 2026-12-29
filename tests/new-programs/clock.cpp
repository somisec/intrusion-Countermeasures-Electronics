// SPDX-License-Identifier: GPL-3.0-or-later
// A window that shows the time.

#include <windows.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

void show_time(HWND window)
{
    PAINTSTRUCT paint;
    HDC dc = BeginPaint(window, &paint);
    SYSTEMTIME now;
    GetLocalTime(&now);
    char text[16];
    wsprintfA(text, "%02d:%02d:%02d", now.wHour, now.wMinute, now.wSecond);
    RECT place;
    GetClientRect(window, &place);
    DrawTextA(dc, text, -1, &place, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    EndPaint(window, &paint);
}

LRESULT CALLBACK on_message(HWND window, UINT message, WPARAM first, LPARAM second)
{
    switch (message) {
    case WM_CREATE:
        SetTimer(window, 1, 1000, nullptr);
        return 0;
    case WM_TIMER:
        InvalidateRect(window, nullptr, TRUE);
        return 0;
    case WM_PAINT:
        show_time(window);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcA(window, message, first, second);
    }
}

int WINAPI WinMain(HINSTANCE program, HINSTANCE, LPSTR, int how)
{
    WNDCLASSA kind{};
    kind.lpfnWndProc = on_message;
    kind.hInstance = program;
    kind.lpszClassName = "clock";
    kind.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    RegisterClassA(&kind);
    HWND window = CreateWindowA("clock", "Clock", WS_OVERLAPPEDWINDOW, 100, 100, 300, 150, nullptr,
                                nullptr, program, nullptr);
    ShowWindow(window, how);
    MSG message;
    while (GetMessageA(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageA(&message);
    }
    return 0;
}
