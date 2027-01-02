// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/script_text.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

// Without the line that it always starts with.
std::string readable(std::span<const std::uint8_t> script)
{
    const std::string text = ice::readable_script(script);
    EXPECT_TRUE(text.starts_with('\n'));
    return text.substr(1);
}

std::string readable(std::string_view script)
{
    return readable(std::span(reinterpret_cast<const std::uint8_t*>(script.data()), script.size()));
}

// This is how PowerShell has it in its memory.
std::string readable(std::u16string_view script)
{
    std::vector<std::uint8_t> bytes;
    for (const char16_t letter : script) {
        bytes.push_back(static_cast<std::uint8_t>(letter & 0xFF));
        bytes.push_back(static_cast<std::uint8_t>(letter >> 8));
    }
    return readable(std::span<const std::uint8_t>(bytes));
}

// Only what ICE has added to a script.
std::string added_to(std::string_view script)
{
    const std::string text = readable(script);
    EXPECT_TRUE(text.starts_with(script)) << text;
    return text.size() > script.size() ? text.substr(script.size() + 1) : "nothing";
}

} // namespace

TEST(ScriptText, KnowsHowTheLettersAreStored)
{
    EXPECT_EQ(readable(u"Get-Date"), "Get-Date");
    EXPECT_EQ(readable("Get-Date"), "Get-Date");
    EXPECT_EQ(readable(u"'\u00E5\u00E4\u00F6 \u65E5\u672C'"), "'åäö 日本'");
    EXPECT_EQ(readable(u"'\U0001F9CA'"), "'\xF0\x9F\xA7\x8A'"); // an ice cube
    EXPECT_EQ(readable(u"a\xD83E"
                       u"b"),
              "a\uFFFDb"); // half of one
    EXPECT_EQ(readable(""), "");
    EXPECT_EQ(readable(u""), "");
    EXPECT_EQ(readable(std::string_view("a\0b", 3)), std::string("a\0b", 3)); // can't be UTF-16
}

// An old version of Windows only checked a script up to the first zero.
TEST(ScriptText, DoesNotEndAtAZero)
{
    EXPECT_EQ(readable(std::u16string_view(u"one\0two", 7)), std::string("one\0two", 7));
}

// In such a script, hardly any byte is zero.
TEST(ScriptText, FindsCommandsInATextThatIsNotEnglish)
{
    const std::string text = readable(std::u16string(1000, u'\u65E5') + u" Get-Date");
    EXPECT_NE(text.find("日 Get-Date"), std::string::npos);
}

TEST(ScriptText, PutsWordsTogether)
{
    EXPECT_EQ(added_to("'Hel'+'lo'"), "'Hello'");
    EXPECT_EQ(added_to("\"Hel\" + \"lo\" + ' all'"), "'Hello all'");
    EXPECT_EQ(added_to("run (('H'+'el') + ('l'+'o')) now"), "run 'Hello' now");
    EXPECT_EQ(added_to("'Hel' +\r\n\t'lo' `\r\n + '!'"), "'Hello!'");
    EXPECT_EQ(added_to("x = \"Hel\" & \"lo\""), "x = 'Hello'"); // Visual Basic
    EXPECT_EQ(added_to("H`e`l`lo"), "Hello");
    EXPECT_EQ(added_to("\"H`el`lo\" + 'H`i'"), "'HelloH`i'");
    EXPECT_EQ(added_to("cmd /c H^e^llo"), "cmd /c Hello");
    EXPECT_EQ(added_to("\u201CHel\u201D + \u2018lo\u2019"), "'Hello'");
    EXPECT_EQ(added_to("'It''s' + ' me'"), "'It's me'");
    EXPECT_EQ(added_to("don't 'Hel'+'lo'"), "don't 'Hello'");
    EXPECT_EQ(added_to("'' + 'a' + $b + 'c' + 'd'"), "'a' + $b + 'cd'");

    for (const std::string_view script :
         {"'Hello' + $name", "'Hello', 'you'", "('Hello')", "1 + 2", "'Hello' +", "'", "''", "(",
          "-", "-join", "[char]", "[char]x", "$('a'", "('a' + "}) {
        EXPECT_EQ(added_to(script), "nothing") << script;
    }
}

TEST(ScriptText, KnowsTheOtherWaysToPutAWordTogether)
{
    for (const std::string_view script : {
             "\"{1}{0}\" -f 'lo', 'Hel'",
             "('{2}{0}{1}'-F'e','llo',\"H\")",
             "('{0}{1}' -f ('H'+'el'), 'lo')",
             "'{0}{1}'-f('Hel','lo')",
             "[char]72+[CHAR]0x65+[char](108)+[char]([byte]108)+[char][int]111",
             "[string][char]72+'ello'",
             "-join ('Hel', 'lo')",
             "-JOIN('H',('e'+'l'),[char]108,'o')",
             "('Hel','lo') -join ''",
             "('Hel','lo')-join[string]''",
             "-join [char[]](72,101,108,108,0x6F)",
             "([char[]](72, 101, 108, 108, 111) -join '')",
             "-join ([char[]](72,101,108,108,111))",
             "-join [char[]]@(72,101,108,108,111)",
             "[string]::Join('', ('Hel', 'lo'))",
             "'Hexxo'.Replace('x', 'l')",
             "'Hexxo'.\"Re`place\"([char]120,'l')",
             "('He'+'xxo') -replace 'x','l'",
             "'Hxexllxo' -creplace 'x'",
             "'Hello'.ToString()",
             "$('Hel' + 'lo')",
         }) {
        EXPECT_EQ(added_to(script), "'Hello'") << script;
    }
    EXPECT_EQ(added_to("('a','b','c') -join ' + '"), "'a + b + c'");
    EXPECT_EQ(added_to("'{{{0}}}' -f 'a'"), "'{a}'");
    EXPECT_EQ(added_to("'a{0}b{1}c' -f '1', '2'"), "'a1b2c'");
    EXPECT_EQ(added_to("('a'+'b' "), "('ab' ");

    for (const std::string_view script :
         {"'{1}' -f 'a'", "'{0:x}' -f 'a'", "'{' -f 'a'", "'a' -force 'b'", "('a', $b) -join ''",
          "'a'.Replace('b', $c)", "'a'.Replace('', 'b')", "[char[]](72, $a)", "-join 'a'",
          "-joiner ('a', 'b')", "'a' -replace $b", "'a' -replace 'a', 'b', 'c'", "'a' 'b'",
          "'a' Replace('a', 'b')", "'a'.Replaces('a', 'b')", "'a'.Replace 'a', 'b'",
          "'a'.Replace('a', 'b'", "('a', 'b').Replace('a', 'b')"}) {
        EXPECT_EQ(added_to(script), "nothing") << script;
    }
}

// Each bracket needs some memory, and there is an end to that.
TEST(ScriptText, KnowsHowDeepAPuzzleMayBe)
{
    struct Level {
        std::string before;
        std::string after;
        int most;
    };
    for (const Level& level :
         {Level{"(", ")", 12}, Level{"-join(", ")", 6}, Level{"[string]::Join('',", ")", 12},
          Level{"'{0}'-f(", ")", 6}, Level{"'x'-replace'x',(", ")", 6},
          Level{"('','')-join(", ")", 6}, Level{"'x'.Replace('x',", ")", 12}}) {
        std::string script = "'a'+'b'";
        int count = 0;
        while (added_to(script) == "'ab'") {
            script = level.before + script + level.after;
            ++count;
        }
        EXPECT_EQ(count - 1, level.most) << script;
    }
}

TEST(ScriptText, FindsTextsInBase64)
{
    // "Hello ICE" as PowerShell has it in its memory, and with one byte for each letter
    EXPECT_EQ(added_to("a 'SABlAGwAbABvACAASQBDAEUA' b"), "Hello ICE");
    EXPECT_EQ(added_to("powershell -enc SGVsbG8gSUNF;"), "Hello ICE");
    EXPECT_EQ(added_to("'SGVsbG8gSU'+'NFIGFuZCB5b3U='"),
              "'SGVsbG8gSUNFIGFuZCB5b3U='\nHello ICE and you");

    EXPECT_EQ(added_to("SGVsbG8gSUM="), "Hello IC"); // eight letters, and no rule looks for less

    // A long word, a picture, and a text that is too short to look for
    EXPECT_EQ(added_to("Get-AuthenticodeSignature FromBase64String"), "nothing");
    EXPECT_EQ(added_to("'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAA'"), "nothing");
    EXPECT_EQ(added_to("SGVsbG8gSQ=="), "nothing");
}

// Somebody could keep ICE busy, and then Windows doesn't wait any longer.
TEST(ScriptText, IsReadyInNoTime)
{
    const auto start = std::chrono::steady_clock::now();
    for (const std::string_view part :
         {"'+'", "'", "' ", "'+ ", "`", "\xE2\x80\x98", "(", "('a',", "'a''b'\"", "[char]1+",
          "-join(", "'{0}{0}'-f(", "'a'.Replace('a','aa')", "$(", "[char[]](1,", "SABlAGwAbABv",
          "'a'+"}) {
        std::string script;
        while (script.size() < 50'000) {
            script += part;
        }
        const std::string text = readable(script);
        EXPECT_GE(text.size(), script.size());
        EXPECT_LE(text.size(), 5 * script.size()) << part;
        EXPECT_FALSE(readable(script + std::string(50'000, ' ') + "+").empty());
    }
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(60));
}

// Each step makes the answer twice as long, and there can be thousands of steps.
TEST(ScriptText, StopsWhenAnAnswerGetsTooLong)
{
    std::string script = "'aaaaaaaaaa'";
    for (int i = 0; i < 1000; ++i) {
        script += ".Replace('a','aa')";
    }
    EXPECT_LT(readable(script).size(), 1'000'000U);
}
