// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string_view>

namespace ice::platform {

// A Windows function that failed. what() is ready to show to the user, in UTF-8:
// "can't open C:\test.txt: The system cannot find the file specified. (error 2)"
class WindowsError : public std::runtime_error {
public:
    // `action` says what we tried to do. `code` comes from GetLastError().
    WindowsError(std::string_view action, std::uint32_t code);

    [[nodiscard]] std::uint32_t code() const noexcept { return code_; }

private:
    std::uint32_t code_;
};

} // namespace ice::platform
