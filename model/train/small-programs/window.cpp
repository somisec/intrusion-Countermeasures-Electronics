// SPDX-License-Identifier: GPL-3.0-or-later
// Shows a window with a circle in it.

#include <windows.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    if (m == WM_PAINT) {
        PAINTSTRUCT p;
        HDC dc = BeginPaint(w, &p);
        Ellipse(dc, 20, 20, 200, 120);
        TextOutW(dc, 60, 60, L"Hello", 5);
        EndPaint(w, &p);
        return 0;
    }
    return DefWindowProcW(w, m, a, b);
}
int WINAPI wWinMain(HINSTANCE i, HINSTANCE, PWSTR, int show)
{
    WNDCLASSW c{};
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = L"example";
    c.hCursor = LoadCursor(nullptr, IDC_ARROW);
    RegisterClassW(&c);
    HWND w = CreateWindowW(L"example", L"Example", WS_OVERLAPPEDWINDOW, 100, 100, 400, 300, nullptr,
                           nullptr, i, nullptr);
    ShowWindow(w, show);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}
