// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/contents.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <span>

namespace ice::platform {

// An open file for a parser. Nothing here depends on how far somebody else has read it.
class FileContents final : public Contents {
public:
    // The file has to stay open as long as this is in use.
    FileContents(HANDLE file, std::uint64_t size) noexcept : file_(file), size_(size) {}

    [[nodiscard]] std::uint64_t size() const override { return size_; }

    // Throws WindowsError if Windows doesn't give it the contents.
    [[nodiscard]] std::size_t read(std::uint64_t place, std::span<std::uint8_t> into) override;

private:
    HANDLE file_;
    std::uint64_t size_;
};

} // namespace ice::platform
