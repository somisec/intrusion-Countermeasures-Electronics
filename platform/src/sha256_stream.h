// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"

#include <windows.h>
// bcrypt.h only works after windows.h.
#include <bcrypt.h>

#include <cstdint>
#include <span>
#include <string_view>

namespace ice::platform {

// Throws if a function from Windows' cryptography (CNG) failed.
void check_cng(NTSTATUS status, std::string_view function);

// One SHA-256 calculation: call update() for every piece, then finish() once.
class Sha256Stream {
public:
    Sha256Stream();
    ~Sha256Stream();

    Sha256Stream(const Sha256Stream&) = delete;
    Sha256Stream& operator=(const Sha256Stream&) = delete;

    void update(std::span<const std::uint8_t> data);
    [[nodiscard]] Sha256Digest finish();

private:
    BCRYPT_HASH_HANDLE handle_ = nullptr;
};

} // namespace ice::platform
