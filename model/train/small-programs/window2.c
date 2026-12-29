/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The same as window.cpp, but in C: it only shows a window. */

#include <windows.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

static LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    PAINTSTRUCT p;
    switch (m) {
    case WM_PAINT:
        TextOutA(BeginPaint(w, &p), 20, 20, "Hello, Windows!", 15);
        EndPaint(w, &p);
        return 0;
    case WM_CLOSE:
        DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcA(w, m, a, b);
    }
}

int WINAPI WinMain(HINSTANCE i, HINSTANCE before, LPSTR command, int show)
{
    WNDCLASSEXA c = {0};
    HWND w;
    MSG m;
    (void)before;
    (void)command;
    c.cbSize = sizeof c;
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    c.hCursor = LoadCursor(NULL, IDC_ARROW);
    c.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    c.lpszClassName = "window";
    if (!RegisterClassExA(&c)) {
        MessageBoxA(NULL, "This didn't work", "Error", MB_ICONERROR);
        return 0;
    }
    w = CreateWindowExA(WS_EX_CLIENTEDGE, "window", "A window", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
                        CW_USEDEFAULT, 320, 200, NULL, NULL, i, NULL);
    ShowWindow(w, show);
    UpdateWindow(w);
    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    return (int)m.wParam;
}
