// SPDX-License-Identifier: GPL-3.0-or-later
// Mixes a colour with three sliders, and writes it into the clipboard.

#include <windows.h>

#include <commctrl.h>

#include <cstdio>
#include <cstring>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")

HWND sliders[3];
COLORREF colour = RGB(128, 128, 128);

void copy(HWND w)
{
    char text[8];
    std::snprintf(text, sizeof text, "#%02X%02X%02X", GetRValue(colour), GetGValue(colour),
                  GetBValue(colour));
    if (!OpenClipboard(w))
        return;
    EmptyClipboard();
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, sizeof text);
    std::memcpy(GlobalLock(memory), text, sizeof text);
    GlobalUnlock(memory);
    SetClipboardData(CF_TEXT, memory);
    CloseClipboard();
}

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    switch (m) {
    case WM_CREATE:
        for (int i = 0; i < 3; ++i) {
            sliders[i] = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD | WS_VISIBLE, 10,
                                         10 + 40 * i, 260, 30, w, nullptr, nullptr, nullptr);
            SendMessageW(sliders[i], TBM_SETRANGE, TRUE, MAKELPARAM(0, 255));
            SendMessageW(sliders[i], TBM_SETPOS, TRUE, 128);
        }
        CreateWindowW(L"BUTTON", L"Copy", WS_CHILD | WS_VISIBLE, 200, 140, 70, 26, w,
                      reinterpret_cast<HMENU>(1), nullptr, nullptr);
        return 0;
    case WM_HSCROLL: {
        int value[3];
        for (int i = 0; i < 3; ++i)
            value[i] = static_cast<int>(SendMessageW(sliders[i], TBM_GETPOS, 0, 0));
        colour = RGB(value[0], value[1], value[2]);
        InvalidateRect(w, nullptr, TRUE);
        return 0;
    }
    case WM_COMMAND:
        copy(w);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT p;
        HDC dc = BeginPaint(w, &p);
        RECT r{10, 140, 180, 220};
        HBRUSH brush = CreateSolidBrush(colour);
        FillRect(dc, &r, brush);
        DeleteObject(brush);
        EndPaint(w, &p);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, a, b);
}

int WINAPI wWinMain(HINSTANCE i, HINSTANCE, PWSTR, int show)
{
    InitCommonControls();
    WNDCLASSW c{};
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = L"colours";
    c.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    c.hCursor = LoadCursor(nullptr, IDC_ARROW);
    RegisterClassW(&c);
    ShowWindow(CreateWindowW(L"colours", L"Colours", WS_OVERLAPPEDWINDOW, 300, 300, 300, 280,
                             nullptr, nullptr, i, nullptr),
               show);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}
