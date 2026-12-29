// SPDX-License-Identifier: GPL-3.0-or-later
// The game with the snake that gets longer whenever it eats something.

#include <windows.h>

#include <cstdlib>
#include <ctime>
#include <deque>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

const int size = 20;
const int cell = 16;
std::deque<POINT> snake{{5, 5}, {4, 5}, {3, 5}};
POINT way{1, 0};
POINT food{12, 9};

bool is_same(POINT a, POINT b)
{
    return a.x == b.x && a.y == b.y;
}

void step(HWND w)
{
    POINT head{snake[0].x + way.x, snake[0].y + way.y};
    bool is_over = head.x < 0 || head.y < 0 || head.x >= size || head.y >= size;
    for (POINT p : snake)
        is_over = is_over || is_same(p, head);
    if (is_over) {
        KillTimer(w, 1);
        MessageBoxA(w, "Game over", "Snake", MB_OK);
        DestroyWindow(w);
        return;
    }
    snake.push_front(head);
    if (is_same(head, food)) {
        food = {rand() % size, rand() % size};
        MessageBeep(MB_OK);
    } else {
        snake.pop_back();
    }
    InvalidateRect(w, nullptr, TRUE);
}

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    switch (m) {
    case WM_CREATE:
        SetTimer(w, 1, 120, nullptr);
        return 0;
    case WM_TIMER:
        step(w);
        return 0;
    case WM_KEYDOWN:
        if (a == VK_LEFT)
            way = {-1, 0};
        if (a == VK_RIGHT)
            way = {1, 0};
        if (a == VK_UP)
            way = {0, -1};
        if (a == VK_DOWN)
            way = {0, 1};
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT p;
        HDC dc = BeginPaint(w, &p);
        SelectObject(dc, GetStockObject(BLACK_BRUSH));
        for (POINT s : snake)
            Rectangle(dc, s.x * cell, s.y * cell, (s.x + 1) * cell, (s.y + 1) * cell);
        SelectObject(dc, GetStockObject(GRAY_BRUSH));
        Ellipse(dc, food.x * cell, food.y * cell, (food.x + 1) * cell, (food.y + 1) * cell);
        EndPaint(w, &p);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(w, m, a, b);
}

int WINAPI WinMain(HINSTANCE i, HINSTANCE, LPSTR, int show)
{
    srand(static_cast<unsigned>(time(nullptr)));
    WNDCLASSA c{};
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = "snake";
    c.hbrBackground = static_cast<HBRUSH>(GetStockObject(WHITE_BRUSH));
    RegisterClassA(&c);
    RECT r{0, 0, size * cell, size * cell};
    AdjustWindowRect(&r, WS_CAPTION | WS_SYSMENU, FALSE);
    ShowWindow(CreateWindowA("snake", "Snake", WS_CAPTION | WS_SYSMENU, 200, 200, r.right - r.left,
                             r.bottom - r.top, nullptr, nullptr, i, nullptr),
               show);
    MSG m;
    while (GetMessageA(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    return 0;
}
