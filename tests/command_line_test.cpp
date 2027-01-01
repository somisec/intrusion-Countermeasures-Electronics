// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/command_line.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

using ice::Command;
using ice::possible_files;
using ice::ways_to_read;

namespace {

bool has(const std::vector<std::string>& files, std::string_view file)
{
    return std::ranges::find(files, file) != files.end();
}

} // namespace

TEST(CommandLine, ReadsAProgramInQuotes)
{
    EXPECT_EQ(ways_to_read(R"("C:\Program Files\App\app.exe" -a "b c")"),
              (std::vector<Command>{{R"(C:\Program Files\App\app.exe)", R"(-a "b c")"}}));
    EXPECT_EQ(ways_to_read(R"(  "app.exe")"), (std::vector<Command>{{"app.exe", ""}}));
    EXPECT_EQ(ways_to_read(R"("no end)"), (std::vector<Command>{{"no end", ""}}));
    EXPECT_EQ(ways_to_read(R"("app.exe"/x)"), (std::vector<Command>{{"app.exe", "/x"}}));
}

TEST(CommandLine, TriesEveryBlankWithoutQuotes)
{
    EXPECT_EQ(ways_to_read(R"(C:\Program Files\App\app.exe -x)"),
              (std::vector<Command>{{R"(C:\Program)", R"(Files\App\app.exe -x)"},
                                    {R"(C:\Program Files\App\app.exe)", "-x"},
                                    {R"(C:\Program Files\App\app.exe -x)", ""}}));
    EXPECT_EQ(ways_to_read("explorer.exe"), (std::vector<Command>{{"explorer.exe", ""}}));
    EXPECT_EQ(ways_to_read(" explorer.exe  "), (std::vector<Command>{{"explorer.exe", ""}}));
    EXPECT_EQ(ways_to_read("a    b"), (std::vector<Command>{{"a", "b"}, {"a    b", ""}}));
    EXPECT_TRUE(ways_to_read("").empty());
    EXPECT_TRUE(ways_to_read(" \t ").empty());
    EXPECT_TRUE(ways_to_read(R"("" a.exe)").empty());
    EXPECT_TRUE(ways_to_read("\"").empty());
}

TEST(CommandLine, KnowsTheSignBetweenALibraryAndItsFunction)
{
    EXPECT_EQ(ways_to_read(R"(C:\a.dll|Run|x y)")[0], (Command{R"(C:\a.dll)", "Run|x y"}));
    EXPECT_EQ(ways_to_read(R"(||C:\a.exe -x)")[0], (Command{R"(C:\a.exe)", "-x"}));
    EXPECT_TRUE(ways_to_read("||").empty());
}

TEST(CommandLine, DoesNotTryForever)
{
    std::string command;
    for (int i = 0; i < 20'000; ++i) {
        command += "a ";
    }
    EXPECT_LE(ways_to_read(command).size(), 50U);
    EXPECT_LE(possible_files(command).size(), 100U);

    command.clear();
    for (int i = 0; i < 20'000; ++i) {
        command += "C:\\a ";
    }
    EXPECT_LE(possible_files(command).size(), 100U);

    // No path is that long.
    const std::string long_name(1'500, 'a');
    EXPECT_EQ(ways_to_read(long_name + " b c"), (std::vector<Command>{{long_name, "b c"}}));
    EXPECT_TRUE(possible_files("C:\\" + long_name).empty());
}

TEST(CommandLine, FindsFilesInTheArguments)
{
    EXPECT_TRUE(has(possible_files(R"(C:\Windows\System32\shell32.dll,Control_RunDLL x)"),
                    R"(C:\Windows\System32\shell32.dll)"));
    EXPECT_TRUE(has(possible_files("sysmain.dll,PfSvWsSwapAssessmentTask"), "sysmain.dll"));
    EXPECT_TRUE(has(possible_files(R"("C:\My app\a b.dll",Run)"), R"(C:\My app\a b.dll)"));
    EXPECT_TRUE(has(possible_files(R"(C:\My app\a b.dll,Run)"), R"(C:\My app\a b.dll)"));
    EXPECT_TRUE(has(possible_files(R"(-w hidden -File "C:\a b\c.ps1" -x)"), R"(C:\a b\c.ps1)"));
    EXPECT_TRUE(has(possible_files(R"(/d /c %systemroot%\system32\silcollector.cmd publish)"),
                    R"(%systemroot%\system32\silcollector.cmd)"));
    EXPECT_TRUE(has(possible_files(R"(--config=C:\a.ini)"), R"(C:\a.ini)"));
    EXPECT_TRUE(has(possible_files(R"(/s /i:C:\a.sct scrobj.dll)"), R"(C:\a.sct)"));
    EXPECT_TRUE(has(possible_files(R"(-jar "C:\x y\z.jar")"), R"(C:\x y\z.jar)"));
}

TEST(CommandLine, FindsFilesInACommandInsideTheArguments)
{
    EXPECT_TRUE(has(possible_files(R"(-c "& 'C:\a b\c.ps1' -Quiet")"), R"(C:\a b\c.ps1)"));
    EXPECT_TRUE(has(possible_files(R"(/c "start "" C:\x\y.vbs")"), R"(C:\x\y.vbs)"));
    EXPECT_TRUE(has(possible_files(R"(/c ""C:\a b\c.bat" /quiet")"), R"(C:\a b\c.bat)"));
    EXPECT_TRUE(has(possible_files(R"(/c cd C:\x&wscript evil.js)"), "evil.js"));
    EXPECT_TRUE(has(possible_files(R"(/c wscript "my script.js")"), "my script.js"));
    EXPECT_TRUE(has(possible_files(R"(-c iex(gc $env:APPDATA\a.txt))"), R"($env:APPDATA\a.txt)"));
    EXPECT_TRUE(has(possible_files("file:///C:/a/b.hta"), "C:/a/b.hta"));
}

TEST(CommandLine, KnowsWhereAPathStarts)
{
    for (const char* const drive : {"a", "z", "A", "Z"}) {
        const std::string path = drive + std::string(R"(:\x y\z.exe)");
        EXPECT_TRUE(has(possible_files("-f " + path + " -x"), path)) << path;
    }
    for (const char* const no_drive : {"0", "9C", "0C", "dataC", "ZC"}) {
        EXPECT_FALSE(
            has(possible_files(no_drive + std::string(R"(:\x y\z.exe)")), R"(C:\x y\z.exe)"))
            << no_drive;
    }
    // Some programs write every backslash twice. So this isn't another computer.
    EXPECT_FALSE(has(possible_files(R"(C:\\x y\\z.exe)"), R"(\\x y\\z.exe)"));
    EXPECT_FALSE(has(possible_files(R"(\\\x\y z.exe)"), R"(\\x\y z.exe)"));
}

TEST(CommandLine, KeepsAPathWhole)
{
    // \a.exe would be something else on another drive.
    EXPECT_EQ(possible_files(R"(D:\a.exe)"), std::vector<std::string>{R"(D:\a.exe)"});
    EXPECT_EQ(possible_files(R"(\\server\share\a.exe)"),
              std::vector<std::string>{R"(\\server\share\a.exe)"});
}

TEST(CommandLine, LeavesOutWhatIsNoFile)
{
    EXPECT_TRUE(possible_files("-minimized /quiet 1 2 x --log-level=3 /c").empty());
    EXPECT_TRUE(possible_files("https://example.com/a.exe").empty());
    EXPECT_TRUE(possible_files("v1. x.123456 -a.b /a.b /i:").empty());
    EXPECT_TRUE(possible_files("").empty());
    EXPECT_EQ(possible_files("a.b x.12345"), (std::vector<std::string>{"a.b", "x.12345"}));
}

TEST(CommandLine, KnowsTheShortNameOfAProgram)
{
    EXPECT_EQ(ice::short_name_of(R"(C:\Windows\System32\CMD.EXE)"), "cmd");
    EXPECT_EQ(ice::short_name_of("powershell"), "powershell");
    EXPECT_EQ(ice::short_name_of("C:/a/b.com"), "b.com");
    EXPECT_EQ(ice::short_name_of(""), "");
}

TEST(CommandLine, KnowsWhichFilesCanRun)
{
    for (const char* const name :
         {"a.exe", "A.PS1", "C:\\a b\\c.js", "x.php", "x.tar.sh", "a.LNK", "table.csv"}) {
        EXPECT_TRUE(ice::can_run(name)) << name;
    }
    for (const char* const name : {"a.md", "a.html", "a.txt", "f_0001a2", "exe", "", "a.exe.txt"}) {
        EXPECT_FALSE(ice::can_run(name)) << name;
    }
}

TEST(CommandLine, KnowsProgramsThatDoWhatTheirArgumentsSay)
{
    EXPECT_TRUE(ice::does_what_arguments_say(R"(%windir%\system32\Rundll32.exe)"));
    EXPECT_TRUE(ice::does_what_arguments_say("powershell"));
    EXPECT_TRUE(ice::does_what_arguments_say("SyncAppvPublishingServer.exe"));
    EXPECT_FALSE(ice::does_what_arguments_say(R"(C:\Windows\System32\svchost.exe)"));
    EXPECT_FALSE(ice::does_what_arguments_say("command"));
}
