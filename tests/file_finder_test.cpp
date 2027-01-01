// SPDX-License-Identifier: GPL-3.0-or-later
#include "file_finder.h"

#include "ice/platform/paths.h"
#include "ice/platform/text.h"

#include "temp_folder.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <algorithm>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace {

using ice::platform::FileFinder;
using Files = std::vector<std::filesystem::path>;

class FindFiles : public TempFolder {
protected:
    [[nodiscard]] static std::filesystem::path in_windows(const wchar_t* name)
    {
        return FileFinder().expand(LR"(\\?\%SystemRoot%\)") + name;
    }

    // Windows doesn't tell capitals from small letters.
    static void expect_same(const Files& files, const Files& expected)
    {
        ASSERT_EQ(files.size(), expected.size());
        for (std::size_t i = 0; i < files.size(); ++i) {
            EXPECT_EQ(CompareStringOrdinal(files[i].c_str(), -1, expected[i].c_str(), -1, TRUE),
                      CSTR_EQUAL)
                << ice::platform::to_display(files[i]) << " and "
                << ice::platform::to_display(expected[i]);
        }
    }

    // A path for a command, without \\?\ in front.
    [[nodiscard]] static std::string text(const std::filesystem::path& path)
    {
        return ice::platform::to_display(path);
    }

    FileFinder finder_{folder()};
};

TEST_F(FindFiles, TriesEveryBlankLikeWindows)
{
    const std::filesystem::path app = write(L"my files/app one.exe", "");
    expect_same(finder_.files_of('"' + text(app) + "\" -x"), {app});
    expect_same(finder_.files_of(text(app) + " -x"), {app});

    // Now, Windows starts this one instead. That's a well-known trick.
    const std::filesystem::path other = write(L"my.exe", "");
    expect_same(finder_.files_of(text(app) + " -x"), {other});
    expect_same(finder_.files_of('"' + text(app) + "\" -x"), {app});
}

TEST_F(FindFiles, FindsProgramsOfWindowsByTheirName)
{
    const Files cmd{in_windows(LR"(System32\cmd.exe)")};
    expect_same(finder_.files_of("cmd.exe"), cmd);
    expect_same(finder_.files_of("cmd /c dir"), cmd);
    expect_same(finder_.files_of("%ComSpec%"), cmd);
    expect_same(finder_.files_of(R"(%windir%\system32\cmd)"), cmd);
    if (!on_wine()) { // that one has it in two folders
        expect_same(finder_.files_of("explorer.exe"), {in_windows(L"explorer.exe")});
    }
    expect_same(finder_.files_of("no-such-program.exe -x"), {});
    expect_same(finder_.files_of(""), {});
}

TEST_F(FindFiles, KnowsTheVariablesOfTheUser)
{
    const std::filesystem::path app = write(L"AppData/Roaming/a.exe", "");
    const std::filesystem::path other = write(L"AppData/Local/Temp/b.exe", "");
    expect_same(finder_.files_of(R"("%AppData%\a.exe")"), {app});
    expect_same(finder_.files_of(R"(%USERPROFILE%\AppData\Roaming\a.exe)"), {app});
    expect_same(finder_.files_of(R"(%TEMP%\b.exe)"), {other});

    EXPECT_EQ(finder_.expand(L"100% of %no_such_variable% and %"),
              L"100% of %no_such_variable% and %");
    EXPECT_EQ(finder_.expand(L"%SystemDrive%%SystemDrive%").size(), 4U);
}

TEST_F(FindFiles, FindsWhatAProgramOfWindowsRuns)
{
    const std::filesystem::path script = write(L"my files/a script.ps1", "");
    const std::filesystem::path library = write(L"a.dll", "");
    const std::filesystem::path text_file = write(L"b.txt", "");
    const auto second_file = [this](const std::string& command) {
        const Files files = finder_.files_of(command);
        return files.size() == 2 ? files[1] : std::filesystem::path();
    };
    EXPECT_EQ(second_file("powershell.exe -File \"" + text(script) + '"'), script);
    EXPECT_EQ(second_file("powershell -c \"& '" + text(script) + "'\""), script);
    EXPECT_EQ(second_file(R"(powershell -c "& $env:USERPROFILE\b.txt")"), text_file);
    EXPECT_EQ(second_file("rundll32 " + text(library) + ",Run 1"), library);
    EXPECT_EQ(second_file("rundll32 " + text(library).substr(0, text(library).size() - 4) + ",Run"),
              library);
    EXPECT_EQ(second_file("cmd /c type " + text(text_file)), text_file);

    // Many programs of Windows can run a file, whatever it's called. For all others, only things
    // that can run are interesting.
    EXPECT_EQ(second_file("where.exe " + text(text_file)), text_file);
    const std::string app = text(write(L"app.exe", ""));
    EXPECT_EQ(second_file(app + " -l " + text(library)), library);
    EXPECT_EQ(second_file(app + " -l " + text(text_file)), "");
}

TEST_F(FindFiles, LooksInTheFoldersOfThePath)
{
    const std::filesystem::path app = write(L"tools/an-app.exe", "");
    std::wstring before(32'767, L'\0');
    before.resize(GetEnvironmentVariableW(L"PATH", before.data(), 32'767));
    SetEnvironmentVariableW(
        L"PATH", (L";C:\\no such folder;;" + in_folder(L"tools").native() + L";C:\\other").c_str());
    const FileFinder finder;
    SetEnvironmentVariableW(L"PATH", before.c_str());
    expect_same(finder.files_of("an-app -x"), {app});
}

TEST_F(FindFiles, LeavesOutFolders)
{
    std::filesystem::create_directory(in_folder(L"a.exe"));
    expect_same(finder_.files_of(text(in_folder(L"a.exe"))), {});
}

TEST_F(FindFiles, LooksInTheFolderOfTheCommandFirst)
{
    const std::filesystem::path app = write(L"cmd.exe", "");
    expect_same(finder_.files_of("cmd.exe", folder()), {app});
    expect_same(finder_.files_of(ice::Command{"cmd.exe", ""}, folder()), {app});
}

TEST_F(FindFiles, TakesAPathWithBlanksAsItIs)
{
    const std::filesystem::path app = write(L"my files/app.exe", "");
    write(L"my.exe", "");
    expect_same(finder_.files_of(ice::Command{text(app), "-x"}), {app});
}

TEST_F(FindFiles, FindsLibrariesAndDrivers)
{
    const auto library = finder_.library(L"kernel32");
    ASSERT_TRUE(library.has_value());
    expect_same({*library}, {in_windows(LR"(System32\kernel32.dll)")});
    EXPECT_FALSE(finder_.library(L"no-such-library").has_value());

    // A driver can have its path in many forms.
    for (const wchar_t* const path :
         {LR"(\SystemRoot\System32\cmd.exe)", LR"(System32\cmd.exe)", LR"(\System32\cmd.exe)",
          LR"(%SystemRoot%\System32\cmd.exe)"}) {
        const auto driver = finder_.driver(path);
        ASSERT_TRUE(driver.has_value()) << ice::platform::to_utf8(path);
        expect_same({*driver}, {in_windows(LR"(System32\cmd.exe)")});
    }
    // A program can use these as well.
    expect_same(finder_.files_of(R"(\SystemRoot\System32\cmd.exe)"),
                {in_windows(LR"(System32\cmd.exe)")});
    expect_same(finder_.files_of(R"(\??\)" + text(in_windows(LR"(System32\cmd.exe)"))),
                {in_windows(LR"(System32\cmd.exe)")});
    expect_same(finder_.files_of(R"(\\.\)" + text(in_windows(LR"(System32\cmd.exe)"))),
                {in_windows(LR"(System32\cmd.exe)")});

    const std::filesystem::path file = write(L"a.sys", "");
    EXPECT_EQ(finder_.driver(LR"(\??\)" + ice::platform::to_utf16(text(file))), file);
}

// Otherwise, a command could make ICE connect to the computer of an attacker.
TEST_F(FindFiles, NeverAsksAnotherComputer)
{
    for (const wchar_t* const path : {LR"(\\server\share\a.exe)", LR"(\\?\UNC\server\share\a.exe)",
                                      LR"(\\.\pipe\a)", LR"(//server/share/a.exe)", L"a.exe", L"C:",
                                      L"C:a.exe", L"1:\\a.exe", L"ab\\a.exe", L""}) {
        EXPECT_FALSE(ice::platform::is_on_this_pc(path)) << ice::platform::to_utf8(path);
    }
    for (wchar_t letter = L'A'; letter <= L'Z'; ++letter) {
        const std::wstring drive = std::wstring(1, letter) + L":\\";
        if (GetDriveTypeW(drive.c_str()) == DRIVE_NO_ROOT_DIR) {
            EXPECT_FALSE(ice::platform::is_on_this_pc(drive + L"a.exe"));
        }
    }
    EXPECT_TRUE(ice::platform::is_on_this_pc(folder()));
    EXPECT_TRUE(ice::platform::is_on_this_pc(in_windows(L"")));

    // This one is really there, but the path doesn't say that it's on this PC.
    const std::string path = text(in_windows(LR"(System32\cmd.exe)"));
    expect_same(finder_.files_of(R"(\\localhost\)" + path.substr(0, 1) + '$' + path.substr(2)), {});
}

} // namespace
