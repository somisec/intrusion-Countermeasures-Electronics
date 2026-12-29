// SPDX-License-Identifier: GPL-3.0-or-later
// Draws a line wherever the mouse goes.

#include <windows.h>

#include <windowsx.h>

#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

std::vector<std::vector<POINT>> lines;

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    const POINT mouse{GET_X_LPARAM(b), GET_Y_LPARAM(b)};
    switch (m) {
    case WM_LBUTTONDOWN:
        lines.push_back({mouse});
        SetCapture(w);
        return 0;
    case WM_MOUSEMOVE:
        if (a & MK_LBUTTON && !lines.empty()) {
            lines.back().push_back(mouse);
            InvalidateRect(w, nullptr, FALSE);
        }
        return 0;
    case WM_LBUTTONUP:
        ReleaseCapture();
        return 0;
    case WM_RBUTTONDOWN:
        lines.clear();
        InvalidateRect(w, nullptr, TRUE);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT p;
        HDC dc = BeginPaint(w, &p);
        HPEN pen = CreatePen(PS_SOLID, 3, RGB(200, 40, 40));
        HGDIOBJ old = SelectObject(dc, pen);
        for (const auto& line : lines)
            Polyline(dc, line.data(), static_cast<int>(line.size()));
        SelectObject(dc, old);
        DeleteObject(pen);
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
    WNDCLASSEXW c{sizeof c};
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = L"paint";
    c.hCursor = LoadCursor(nullptr, IDC_CROSS);
    c.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    if (!RegisterClassExW(&c))
        return 1;
    HWND w = CreateWindowExW(0, L"paint", L"Draw something", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
                             CW_USEDEFAULT, 640, 480, nullptr, nullptr, i, nullptr);
    ShowWindow(w, show);
    UpdateWindow(w);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return static_cast<int>(m.wParam);
}
