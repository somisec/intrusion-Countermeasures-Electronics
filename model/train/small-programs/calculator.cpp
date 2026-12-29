// SPDX-License-Identifier: GPL-3.0-or-later
// A window with two numbers and a button for each way to put them together.

#include <windows.h>

#include <string>

#pragma comment(lib, "user32.lib")

HWND first, second, result;

double number_in(HWND edit)
{
    wchar_t text[64];
    GetWindowTextW(edit, text, 64);
    return _wtof(text);
}

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_CREATE) {
        const DWORD style = WS_CHILD | WS_VISIBLE | WS_BORDER | ES_RIGHT;
        first = CreateWindowW(L"EDIT", L"12", style, 10, 10, 160, 24, w, nullptr, nullptr, nullptr);
        second = CreateWindowW(L"EDIT", L"7", style, 10, 40, 160, 24, w, nullptr, nullptr, nullptr);
        result = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_RIGHT, 10, 110, 160, 24,
                               w, nullptr, nullptr, nullptr);
        const wchar_t* signs[] = {L"+", L"-", L"*", L"/"};
        for (int i = 0; i < 4; ++i) {
            CreateWindowW(L"BUTTON", signs[i], WS_CHILD | WS_VISIBLE, 10 + 42 * i, 72, 34, 28, w,
                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(i + 1)), nullptr, nullptr);
        }
        return 0;
    }
    if (m == WM_COMMAND && LOWORD(a) >= 1 && LOWORD(a) <= 4) {
        const double x = number_in(first);
        const double y = number_in(second);
        double z = x + y;
        if (LOWORD(a) == 2)
            z = x - y;
        if (LOWORD(a) == 3)
            z = x * y;
        if (LOWORD(a) == 4)
            z = y != 0 ? x / y : 0;
        SetWindowTextW(result, std::to_wstring(z).c_str());
        return 0;
    }
    if (m == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, a, b);
}

int WINAPI wWinMain(HINSTANCE i, HINSTANCE, PWSTR, int show)
{
    WNDCLASSW c{};
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = L"calculator";
    c.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    RegisterClassW(&c);
    ShowWindow(CreateWindowW(L"calculator", L"Calculator", WS_OVERLAPPEDWINDOW, 200, 200, 200, 190,
                             nullptr, nullptr, i, nullptr),
               show);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}
