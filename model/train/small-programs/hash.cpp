// SPDX-License-Identifier: GPL-3.0-or-later
// Prints the SHA-256 hash of a file.

#include <windows.h>

#include <bcrypt.h>

#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

int main(int argc, char** argv)
{
    std::ifstream f(argc > 1 ? argv[1] : argv[0], std::ios::binary);
    std::vector<unsigned char> d{std::istreambuf_iterator<char>(f), {}}, h(32);
    BCRYPT_ALG_HANDLE a;
    BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    BCryptHash(a, nullptr, 0, d.data(), static_cast<ULONG>(d.size()), h.data(), 32);
    for (int b : h)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << b;
    std::cout << '\n';
}
