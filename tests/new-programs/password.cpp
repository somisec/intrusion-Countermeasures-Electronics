// SPDX-License-Identifier: GPL-3.0-or-later
// Makes a new password, and puts it into the clipboard.

#include <windows.h>

#include <cstring>
#include <iostream>
#include <random>
#include <string>

#pragma comment(lib, "user32.lib")

std::string make_password(std::size_t size)
{
    const std::string letters = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!?#%";
    std::random_device random;
    std::uniform_int_distribution<std::size_t> pick(0, letters.size() - 1);
    std::string password;
    while (password.size() < size) {
        password += letters[pick(random)];
    }
    return password;
}

bool copy_to_clipboard(const std::string& text)
{
    if (!OpenClipboard(nullptr)) {
        return false;
    }
    EmptyClipboard();
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, text.size() + 1);
    std::memcpy(GlobalLock(memory), text.c_str(), text.size() + 1);
    GlobalUnlock(memory);
    SetClipboardData(CF_TEXT, memory);
    CloseClipboard();
    return true;
}

int main(int argc, char** argv)
{
    const std::string password = make_password(argc > 1 ? std::stoul(argv[1]) : 16);
    std::cout << password << '\n';
    if (copy_to_clipboard(password)) {
        std::cout << "It's in the clipboard now.\n";
    }
}
