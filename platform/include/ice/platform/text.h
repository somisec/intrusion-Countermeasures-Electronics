// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>

namespace ice::platform {

// Converts Windows text (UTF-16) to UTF-8, which the rest of the project uses.
// Broken characters become U+FFFD, so a malformed file name can't stop a scan.
[[nodiscard]] std::string to_utf8(std::wstring_view text);

// The same for a text from somebody else that the user gets to see. Characters that can hide
// something, or turn a text around, become U+FFFD as well.
[[nodiscard]] std::string to_safe_utf8(std::wstring text);

// The opposite, for Windows functions that show a text.
[[nodiscard]] std::wstring to_utf16(std::string_view text);

} // namespace ice::platform
