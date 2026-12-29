// SPDX-License-Identifier: GPL-3.0-or-later
// Turns a triangle around with OpenGL.

#include <windows.h>

#include <GL/gl.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "opengl32.lib")

bool is_open = true;

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_CLOSE || (m == WM_KEYDOWN && a == VK_ESCAPE)) {
        is_open = false;
        return 0;
    }
    if (m == WM_SIZE)
        glViewport(0, 0, LOWORD(b), HIWORD(b));
    return DefWindowProcA(w, m, a, b);
}

int WINAPI WinMain(HINSTANCE i, HINSTANCE, LPSTR, int show)
{
    WNDCLASSA c{};
    c.style = CS_OWNDC;
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = "triangle";
    RegisterClassA(&c);
    HWND w = CreateWindowA("triangle", "Triangle", WS_OVERLAPPEDWINDOW, 100, 100, 500, 500, nullptr,
                           nullptr, i, nullptr);
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR p{};
    p.nSize = sizeof p;
    p.nVersion = 1;
    p.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    p.cColorBits = 24;
    SetPixelFormat(dc, ChoosePixelFormat(dc, &p), &p);
    HGLRC gl = wglCreateContext(dc);
    wglMakeCurrent(dc, gl);
    ShowWindow(w, show);
    while (is_open) {
        MSG m;
        while (PeekMessageA(&m, nullptr, 0, 0, PM_REMOVE))
            DispatchMessageA(&m);
        glClear(GL_COLOR_BUFFER_BIT);
        glRotatef(1, 0, 0, 1);
        glBegin(GL_TRIANGLES);
        glColor3f(1, 0, 0);
        glVertex2f(0, 0.8f);
        glColor3f(0, 1, 0);
        glVertex2f(-0.7f, -0.4f);
        glColor3f(0, 0, 1);
        glVertex2f(0.7f, -0.4f);
        glEnd();
        SwapBuffers(dc);
        Sleep(10);
    }
    wglMakeCurrent(nullptr, nullptr);
    wglDeleteContext(gl);
    return 0;
}
