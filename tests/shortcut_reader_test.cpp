// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/shortcut_reader.h"

#include "ice/byte_io.h"
#include "ice/contents.h"
#include "test_shortcut.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

using ice::ShortcutInfo;
using Texts = std::vector<std::string>;

namespace {

ShortcutInfo read(std::span<const std::uint8_t> bytes)
{
    ice::MemoryContents contents(bytes);
    return ice::read_shortcut(contents);
}

ShortcutInfo read(const TestShortcut& shortcut)
{
    return read(shortcut.build());
}

} // namespace

TEST(ShortcutReader, FollowsTheFoldersFromTheDriveToTheTarget)
{
    for (const int version : {3, 7, 8, 9}) {
        const ShortcutInfo info = read({.folders = {u"C:\\", u"Program Files", u"App", u"app.exe"},
                                        .version_of_names = version});
        EXPECT_EQ(info.targets, Texts{"C:\\Program Files\\App\\app.exe"}) << version;
        EXPECT_EQ(info.extra_bytes, 0U);
    }
}

TEST(ShortcutReader, UsesTheShortNamesIfThereIsNothingElse)
{
    const ShortcutInfo info =
        read({.folders = {u"C:\\", u"Program Files", u"app.exe"}, .has_long_names = false});
    EXPECT_EQ(info.targets, Texts{"C:\\SHORT~1\\SHORT~1"});
}

TEST(ShortcutReader, GivesNoPathForSomethingThatIsNotOnTheDisk)
{
    // The second step isn't a folder but a part of the Control Panel.
    std::vector<std::uint8_t> bytes =
        TestShortcut{.folders = {u"C:\\", u"Folder", u"app.exe"}}.build();
    bytes[78 + 20 + 25 + 2] = 0x71;
    EXPECT_EQ(read(bytes).targets, Texts{});

    // And here, the list doesn't start with a drive.
    bytes = TestShortcut{.folders = {u"??", u"app.exe"}}.build();
    EXPECT_EQ(read(bytes).targets, Texts{});
}

TEST(ShortcutReader, ReadsThePathInTheDetails)
{
    EXPECT_EQ(read({.local_path = "C:\\old\\a.exe"}).targets, Texts{"C:\\old\\a.exe"});
    // Nobody knows what the letters from 80 to 9F mean on another PC.
    EXPECT_EQ(read({.local_path = "C:\\\x80\x9F\xA0\xE5"}).targets,
              Texts{"C:\\\uFFFD\uFFFD\u00A0\u00E5"});
    EXPECT_EQ(read({.local_path = "C:\\old", .rest_of_path = "b.exe"}).targets,
              Texts{"C:\\old\\b.exe"});
    EXPECT_EQ(read({.local_path = "C:\\???.exe", .newer_path = u"C:\\日本.exe"}).targets,
              Texts{"C:\\日本.exe"});
    EXPECT_EQ(read({.local_path = "C:\\caf\xE9.exe"}).targets, Texts{"C:\\café.exe"});
}

TEST(ShortcutReader, ReadsATargetOnAnotherComputer)
{
    const ShortcutInfo info =
        read({.network_folder = "\\\\server\\share", .rest_of_path = "tools\\a.exe"});
    EXPECT_EQ(info.targets, Texts{"\\\\server\\share\\tools\\a.exe"});
}

TEST(ShortcutReader, ReadsTheTexts)
{
    for (const bool old : {false, true}) {
        const ShortcutInfo info = read({.description = u"An app",
                                        .relative_target = u"..\\app.exe",
                                        .folder = u"C:\\work",
                                        .arguments = u"-one \"two three\"",
                                        .icon = u"C:\\icon.ico",
                                        .has_old_texts = old});
        EXPECT_EQ(info.relative_target, "..\\app.exe");
        EXPECT_EQ(info.arguments, "-one \"two three\"");
        EXPECT_EQ(info.extra_bytes, 0U);
    }
    EXPECT_EQ(read({.arguments = u"only this"}).arguments, "only this");
    EXPECT_EQ(read({.description = u"no arguments"}).arguments, "");
}

TEST(ShortcutReader, SeesEveryTargetThatIsDifferent)
{
    // Windows shows one of them to the user, and can start another one.
    const ShortcutInfo info = read({.folders = {u"C:\\", u"two.exe"},
                                    .local_path = "C:\\three.exe",
                                    .target_with_variables = u"%windir%\\one.exe"});
    EXPECT_EQ(info.targets, (Texts{"%windir%\\one.exe", "C:\\two.exe", "C:\\three.exe"}));

    EXPECT_EQ(read({.folders = {u"C:\\", u"Same.exe"}, .local_path = "c:\\SAME.EXE"}).targets,
              Texts{"C:\\Same.exe"});
    EXPECT_EQ(
        read({.target_with_variables = u"%a%.exe", .old_target_with_variables = "%b%.exe"}).targets,
        (Texts{"%a%.exe", "%b%.exe"}));
}

TEST(ShortcutReader, DoesNotReadMoreThanWindows)
{
    // There is always space for 260 letters. Here, there is more behind them.
    constexpr std::ptrdiff_t start = 76;
    constexpr std::ptrdiff_t size = 8 + 260 + 520;
    std::vector<std::uint8_t> bytes =
        TestShortcut{.target_with_variables = std::u16string(260, u'a')}.build();
    bytes.insert(bytes.begin() + start + size, 100, 'b');
    bytes[start] += 100;
    ShortcutInfo info = read(bytes);
    EXPECT_EQ(info.targets, Texts{std::string(260, 'a')});
    EXPECT_EQ(info.extra_bytes, 0U);

    // And nobody needs hundreds of targets.
    bytes = TestShortcut{.target_with_variables = u"0"}.build();
    for (int i = 1; i < 500; ++i) {
        const std::vector<std::uint8_t> other =
            TestShortcut{.target_with_variables = {static_cast<char16_t>(u'0' + i)}}.build();
        bytes.insert(bytes.end() - 4, other.begin() + start, other.begin() + start + size);
    }
    info = read(bytes);
    ASSERT_FALSE(info.targets.empty());
    EXPECT_EQ(info.targets.front(), "0");
    EXPECT_LE(info.targets.size(), 10U);
    EXPECT_EQ(info.extra_bytes, 0U);
}

TEST(ShortcutReader, NoticesWhatComesAfterTheEnd)
{
    const ShortcutInfo info = read({.local_path = "C:\\a.exe", .after_the_end = "MZ and so on"});
    EXPECT_EQ(info.extra_bytes, 12U);
}

TEST(ShortcutReader, ReadsLettersThatNeedTwoNumbers)
{
    EXPECT_EQ(read({.arguments = u"\U0001F9CA"}).arguments, "\xF0\x9F\xA7\x8A"); // an ice cube
    EXPECT_EQ(read({.arguments = u"a\xD83E"
                                 u"b"})
                  .arguments,
              "a\uFFFDb"); // half of one
}

TEST(ShortcutReader, RefusesAnythingElse)
{
    EXPECT_THROW((void)read(std::vector<std::uint8_t>{}), ice::DamagedData);
    EXPECT_THROW((void)read(std::vector<std::uint8_t>(1000)), ice::DamagedData);
    std::vector<std::uint8_t> bytes = TestShortcut{}.build();
    bytes.resize(75);
    EXPECT_THROW((void)read(bytes), ice::DamagedData);
}

TEST(ShortcutReader, GetsAlongWithAnEarlyEnd)
{
    const std::vector<std::uint8_t> bytes =
        TestShortcut{.folders = {u"C:\\", u"Folder", u"app.exe"},
                     .local_path = "C:\\other.exe",
                     .description = u"text",
                     .arguments = u"more text",
                     .target_with_variables = u"%windir%\\one.exe",
                     .after_the_end = "more"}
            .build();
    for (std::size_t size = 76; size < bytes.size(); ++size) {
        const ShortcutInfo info = read(std::span(bytes).first(size));
        EXPECT_LE(info.targets.size(), 4U);
    }
}
