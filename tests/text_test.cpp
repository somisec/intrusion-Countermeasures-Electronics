// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/text.h"

#include <gtest/gtest.h>

#include <string>

namespace {

using ice::platform::to_utf16;
using ice::platform::to_utf8;

TEST(ToUtf8, KeepsSwedishLetters)
{
    EXPECT_EQ(to_utf8(L"r\u00E4ksm\u00F6rg\u00E5s"), "r\xC3\xA4ksm\xC3\xB6rg\xC3\xA5s");
}

TEST(ToUtf8, AcceptsEmptyText)
{
    EXPECT_EQ(to_utf8(L""), "");
}

// Windows allows file names that aren't valid text, and malware uses that.
TEST(ToUtf8, ReplacesBrokenCharacters)
{
    const std::wstring half_a_character(1, static_cast<wchar_t>(0xD800));

    EXPECT_EQ(to_utf8(half_a_character + L".exe"), "\xEF\xBF\xBD.exe");
}

TEST(ToUtf16, IsTheOppositeOfToUtf8)
{
    const std::wstring text = L"r\u00E4ksm\u00F6rg\u00E5s \u2744 \U0001F9CA";

    EXPECT_EQ(to_utf16(to_utf8(text)), text);
    EXPECT_EQ(to_utf16(""), L"");
    EXPECT_EQ(to_utf16("\xFF.exe"), L"\uFFFD.exe");
}

} // namespace
