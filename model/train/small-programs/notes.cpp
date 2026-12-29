// SPDX-License-Identifier: GPL-3.0-or-later
// A small text editor that can open and save a file.

#include <windows.h>

#include <commdlg.h>

#include <fstream>
#include <iterator>
#include <string>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comdlg32.lib")

HWND edit;

std::string ask_for_file(HWND w, bool is_new)
{
    char path[MAX_PATH] = "";
    OPENFILENAMEA o{};
    o.lStructSize = sizeof o;
    o.hwndOwner = w;
    o.lpstrFilter = "Text\0*.txt\0Everything\0*.*\0";
    o.lpstrFile = path;
    o.nMaxFile = MAX_PATH;
    o.Flags = is_new ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST;
    const BOOL ok = is_new ? GetSaveFileNameA(&o) : GetOpenFileNameA(&o);
    return ok ? path : "";
}

void open_file(HWND w)
{
    std::ifstream file(ask_for_file(w, false), std::ios::binary);
    std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (file)
        SetWindowTextA(edit, text.c_str());
}

void save_file(HWND w)
{
    std::string text(static_cast<size_t>(GetWindowTextLengthA(edit)) + 1, '\0');
    GetWindowTextA(edit, &text[0], static_cast<int>(text.size()));
    text.pop_back();
    std::ofstream(ask_for_file(w, true), std::ios::binary) << text;
}

LRESULT CALLBACK answer(HWND w, UINT m, WPARAM a, LPARAM b)
{
    switch (m) {
    case WM_CREATE:
        edit = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE, 0, 0, 0,
                             0, w, nullptr, nullptr, nullptr);
        SendMessageA(edit, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(ANSI_FIXED_FONT)),
                     TRUE);
        return 0;
    case WM_SIZE:
        MoveWindow(edit, 0, 0, LOWORD(b), HIWORD(b), TRUE);
        return 0;
    case WM_COMMAND:
        if (a == 1)
            open_file(w);
        if (a == 2)
            save_file(w);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(w, m, a, b);
}

int WINAPI WinMain(HINSTANCE i, HINSTANCE, LPSTR, int show)
{
    WNDCLASSA c{};
    c.lpfnWndProc = answer;
    c.hInstance = i;
    c.lpszClassName = "notes";
    c.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    RegisterClassA(&c);
    HMENU menu = CreateMenu();
    AppendMenuA(menu, MF_STRING, 1, "Open");
    AppendMenuA(menu, MF_STRING, 2, "Save");
    ShowWindow(CreateWindowA("notes", "Notes", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, 0, 600, 400,
                             nullptr, menu, i, nullptr),
               show);
    MSG m;
    while (GetMessageA(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    return 0;
}
