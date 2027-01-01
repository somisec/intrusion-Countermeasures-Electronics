// SPDX-License-Identifier: GPL-3.0-or-later
#include "startup_text.h"

#include <gtest/gtest.h>

#include <deque>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using ice::platform::FileDetails;
using ice::platform::StartsWith;
using ice::platform::StartupEntry;
using State = ice::SignatureInfo::State;

bool has(const std::string& text, std::string_view part)
{
    return text.find(part) != std::string::npos;
}

class StartupText : public testing::Test {
protected:
    // Every file comes with what ICE knows about it. They all stay in memory until the end.
    struct File {
        const wchar_t* path;
        ice::SignatureInfo signature;
        std::optional<ice::ShortcutInfo> shortcut{};
    };

    void add(StartupEntry entry, const std::vector<File>& files)
    {
        CheckedEntry checked{.entry = std::move(entry), .details = {}};
        for (const File& file : files) {
            checked.entry.files.emplace_back(file.path);
            FileDetails& details = details_.emplace_back();
            details.signature = file.signature;
            details.shortcut = file.shortcut;
            checked.details.push_back(&details);
        }
        entries_.push_back(std::move(checked));
    }

    [[nodiscard]] std::string list(const ListOptions& options = {})
    {
        left_out_ = {};
        return startup_list(entries_, options, left_out_);
    }

    const ice::SignatureInfo not_signed_;
    const ice::SignatureInfo signed_{State::genuine, "Somebody Ltd.", false};
    const ice::SignatureInfo windows_{State::genuine, "Microsoft Windows", true};
    LeftOut left_out_;

private:
    std::vector<CheckedEntry> entries_;
    std::deque<FileDetails> details_;
};

TEST_F(StartupText, ShowsWhatDoesNotBelongToWindows)
{
    add({.when = StartsWith::windows, .name = "Service"}, {{LR"(C:\b.exe)", signed_}});
    add({.when = StartsWith::sign_in, .name = "zoo"}, {{LR"(C:\z.exe)", not_signed_}});
    add({.when = StartsWith::sign_in, .name = "Zulu"}, {{LR"(C:\z2.exe)", not_signed_}});
    add({.when = StartsWith::sign_in, .name = "App"}, {{LR"(\\?\C:\a.exe)", signed_}});
    add({.when = StartsWith::sign_in, .name = "an app"}, {{LR"(C:\a2.exe)", signed_}});
    add({.when = StartsWith::sign_in, .name = "App"}, {{LR"(\\?\C:\a.exe)", signed_}}); // only once
    add({.when = StartsWith::sign_in, .name = "Explorer"}, {{LR"(C:\explorer.exe)", windows_}});
    EXPECT_EQ(list(), R"(When you sign in:
  an app                            Somebody Ltd.                     C:\a2.exe
  App                               Somebody Ltd.                     C:\a.exe
  zoo                               (not signed)                      C:\z.exe
  Zulu                              (not signed)                      C:\z2.exe

Together with Windows:
  Service                           Somebody Ltd.                     C:\b.exe
)");
    EXPECT_EQ(left_out_.windows, 1U);
    EXPECT_TRUE(
        has(list({.show_all = true}), R"(Microsoft Windows                 C:\explorer.exe)"));
}

TEST_F(StartupText, IsEmptyIfThereIsNothingToShow)
{
    EXPECT_EQ(list(), "");
    add({.name = "Explorer"}, {{LR"(C:\explorer.exe)", windows_}});
    EXPECT_EQ(list(), "");
}

// Who wants to turn something off has to know where it is.
TEST_F(StartupText, ShowsThePlaces)
{
    add({.name = "App", .place = R"(HKCU\Software\Run)"},
        {{LR"(C:\a.exe)", signed_}, {LR"(C:\b.dll)", signed_}});
    add({.name = "Other", .place = R"(HKLM\Software\Run)"}, {{LR"(C:\a.exe)", signed_}});
    EXPECT_EQ(list({.show_places = true}), R"(When you sign in:
  App                               Somebody Ltd.                     C:\a.exe
                                    Somebody Ltd.                     C:\b.dll
                                                                      where: HKCU\Software\Run
  Other                             Somebody Ltd.                     C:\a.exe
                                                                      where: HKLM\Software\Run
)");
}

// If a part of Windows runs a script or a library, that's what people want to see.
TEST_F(StartupText, ShowsTheFileThatMatters)
{
    add({.name = "Script"},
        {{LR"(C:\Windows\powershell.exe)", windows_}, {LR"(C:\a.ps1)", not_signed_}});
    add({.name = "Two"}, {{LR"(C:\one.exe)", signed_}, {LR"(C:\two.dll)", not_signed_}});
    add({.name = "Shortcut"},
        {{LR"(C:\x.lnk)", not_signed_, ice::ShortcutInfo{}}, {LR"(C:\target.exe)", signed_}});
    add({.name = "To Windows"}, {{LR"(C:\y.lnk)", not_signed_, ice::ShortcutInfo{}},
                                 {LR"(C:\Windows\notepad.exe)", windows_}});
    add({.name = "To nothing"}, {{LR"(C:\z.lnk)", not_signed_, ice::ShortcutInfo{}}});
    add({.name = "To another"}, {{LR"(C:\1.lnk)", not_signed_, ice::ShortcutInfo{}},
                                 {LR"(C:\2.lnk)", not_signed_, ice::ShortcutInfo{}}});
    EXPECT_EQ(list(), R"(When you sign in:
  Script                            (not signed)                      C:\a.ps1
  Shortcut                          Somebody Ltd.                     C:\target.exe
  To another                        (not signed)                      C:\1.lnk
                                    (not signed)                      C:\2.lnk
  To nothing                        (not signed)                      C:\z.lnk
  Two                               Somebody Ltd.                     C:\one.exe
                                    (not signed)                      C:\two.dll
)");
    EXPECT_EQ(left_out_.windows, 1U);
}

TEST_F(StartupText, SaysWhatNobodyHasChecked)
{
    add({.name = "Command", .command = "cmd /c \x1B[2K echo", .is_only_a_command = true},
        {{LR"(C:\Windows\cmd.exe)", windows_}});
    add({.name = "Far away", .command = R"(\\server\a.exe)", .is_elsewhere = true}, {});
    const std::string text = list();
    EXPECT_TRUE(has(text, "(only a command)                  cmd /c \uFFFD[2K echo\n")) << text;
    EXPECT_TRUE(has(text, "(not checked)                     \\\\server\\a.exe\n")) << text;
}

TEST_F(StartupText, CountsWhatItLeavesOut)
{
    add({.when = StartsWith::driver, .name = "Good"}, {{LR"(C:\a.sys)", signed_}});
    add({.when = StartsWith::driver, .name = "Strange"}, {{LR"(C:\b.sys)", not_signed_}});
    add({.name = "Off", .command = "off.exe", .is_on = false}, {{LR"(C:\off.exe)", not_signed_}});
    add({.name = "Gone", .command = "gone.exe"}, {});
    add({.name = "Lost", .command = "C:\\lost.exe", .names_a_lost_file = true}, {});
    const std::string text = list();
    EXPECT_TRUE(has(text, "(nothing there)                   C:\\lost.exe"));
    EXPECT_TRUE(has(text, "Strange"));
    EXPECT_FALSE(has(text, "Good"));
    EXPECT_FALSE(has(text, "Off"));
    EXPECT_FALSE(has(text, "Gone"));
    EXPECT_EQ(left_out_.drivers, 1U);
    EXPECT_EQ(left_out_.turned_off, 1U);
    EXPECT_EQ(left_out_.missing, 1U);

    const std::string all = list({.show_all = true});
    EXPECT_TRUE(has(all, "Good"));
    EXPECT_TRUE(has(all, "(turned off)                      off.exe"));
    EXPECT_TRUE(has(all, "(nothing there)                   gone.exe"));
}

// Some of these letters need more than one byte, and everything has to fit under each other.
TEST_F(StartupText, KeepsTheColumnsStraight)
{
    add({.name = std::string("åäö") + std::string(40, 'x')}, {{LR"(C:\a.exe)", not_signed_}});
    add({.name = std::string("日本語")}, {{LR"(C:\b.exe)", not_signed_}});
    add({.name = std::string(32, 'y')}, {{LR"(C:\c.exe)", not_signed_}}); // just fits
    const std::string text = list();
    EXPECT_TRUE(has(text, "  åäö" + std::string(26, 'x') + "...  (not signed)")) << text;
    EXPECT_TRUE(has(text, "  日本語" + std::string(31, ' ') + "(not signed)")) << text;
    EXPECT_TRUE(has(text, "  " + std::string(32, 'y') + "  (not signed)")) << text;
}

TEST_F(StartupText, ExplainsTricks)
{
    StartupEntry entry{.when = StartsWith::sign_in,
                       .name = "Updater",
                       .place = "HKCU\\Run",
                       .command = "cmd /c x"};
    EXPECT_EQ(describe_tricks(entry), "");
    entry.tricks = {{.name = "one", .description = "it's strange"},
                    {.name = "two", .description = "it's bad", .verdict = ice::Verdict::malicious}};
    EXPECT_EQ(describe_tricks(entry), "malicious: Updater starts when you sign in\n"
                                      "    it's strange (one)\n"
                                      "    it's bad (two)\n"
                                      "    where: HKCU\\Run\n"
                                      "    command: cmd /c x");
    entry.is_on = false;
    EXPECT_EQ(who_starts(entry),
              "    Updater starts when you sign in, but it's turned off\n    where: HKCU\\Run");
}

TEST(ShortcutText, SaysWhatAShortcutOpens)
{
    EXPECT_EQ(describe_shortcut({.targets = {R"(C:\a.exe)"}, .arguments = "-x"}),
              "This shortcut opens:\n    C:\\a.exe\nIt also says:\n    -x");
    EXPECT_TRUE(has(describe_shortcut({.targets = {"a", "b"}}), "more than one file"));
    EXPECT_TRUE(has(describe_shortcut({}), "doesn't open a file"));
}

} // namespace
