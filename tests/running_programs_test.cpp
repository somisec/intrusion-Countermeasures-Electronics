// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/running_programs.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace {

using ice::CodeLoaded;
using ice::LoadReport;
using ice::ProcessReport;
using ice::ProgramNews;
using ice::ProgramStarted;
using ice::RunningPrograms;

constexpr char me[] = "S-1-5-21-1-2-3-1001";
constexpr char somebody_else[] = "S-1-12-1-4-5-6-7"; // an account with Microsoft
constexpr char windows[] = "S-1-5-18";

std::u16string disk(const std::u16string& path)
{
    return u"\\Device\\HarddiskVolume3\\" + path;
}

// A PC with a few programs: explorer.exe (100) and editor.exe (200) are mine, and services.exe (4)
// belongs to Windows.
class RunningProgramsTest : public testing::Test {
protected:
    RunningProgramsTest()
    {
        programs.was_running({.process = 4, .name = "services.exe"});
        programs.was_running({.process = 100,
                              .parent = 90,
                              .user = me,
                              .name = "explorer.exe",
                              .command = u"C:\\Windows\\Explorer.EXE"});
        EXPECT_FALSE(programs.had_loaded({4, disk(u"Windows\\System32\\services.exe")}));
        EXPECT_FALSE(programs.had_loaded({100, disk(u"Windows\\System32\\ntdll.dll")}));
        EXPECT_TRUE(programs.had_loaded({100, disk(u"Windows\\explorer.exe")}));
        EXPECT_EQ(start(200, 100, me, u"a\\editor.exe", u"editor.exe b.txt"), me);
    }

    // Gives the user who gets the news.
    std::string start(std::uint32_t process, std::uint32_t parent, const std::string& user,
                      const std::u16string& file, const std::u16string& command,
                      std::uint32_t real_parent = 0)
    {
        programs.has_started(
            {.process = process, .parent = parent, .user = user, .name = {}, .command = command},
            real_parent == 0 ? parent : real_parent, 5000);
        const std::optional<RunningPrograms::News> news =
            programs.has_loaded({process, disk(file)});
        last = news ? std::get<ProgramStarted>(news->news) : ProgramStarted{};
        return news ? news->user : "";
    }

    // The same for a library. Gives whether anybody hears about it.
    bool loads(std::uint32_t process, const std::u16string& file)
    {
        const std::optional<RunningPrograms::News> news = programs.has_loaded({process, file});
        if (news) {
            EXPECT_EQ(news->user, me);
            EXPECT_EQ(std::get<CodeLoaded>(news->news), (CodeLoaded{process, file}));
        }
        return news.has_value();
    }

    RunningPrograms programs{u"\\Device\\HarddiskVolume3\\Windows"};
    ProgramStarted last;
};

TEST_F(RunningProgramsTest, TellTheUserWhatHasStarted)
{
    EXPECT_EQ(last, (ProgramStarted{.process = 200,
                                    .time = 5000,
                                    .file = disk(u"a\\editor.exe"),
                                    .command = u"editor.exe b.txt",
                                    .parent = 100,
                                    .parent_file = disk(u"Windows\\explorer.exe")}));
}

TEST_F(RunningProgramsTest, TellNobodyElse)
{
    EXPECT_EQ(start(300, 100, somebody_else, u"b.exe", u"b.exe --password secret"), somebody_else);
    EXPECT_EQ(start(400, 4, windows, u"c.exe", u"c.exe"), "");

    EXPECT_EQ(programs.programs_of(me).size(), 2U);
    EXPECT_EQ(programs.programs_of(somebody_else).size(), 1U);
    EXPECT_EQ(programs.programs_of(windows).size(), 0U);
    EXPECT_EQ(programs.programs_of("").size(), 0U);
    EXPECT_EQ(programs.users(), (std::vector<std::string>{somebody_else, me}));
}

// Only the file, because that's no secret. Everybody can see it in Task Manager.
TEST_F(RunningProgramsTest, SayWhoHasStartedAProgram)
{
    EXPECT_EQ(start(500, 4, me, u"d.exe", u"d.exe"), me);
    EXPECT_EQ(last.parent_file, disk(u"Windows\\System32\\services.exe"));
    EXPECT_EQ(start(600, 9999, me, u"e.exe", u"e.exe"), me);
    EXPECT_EQ(last.parent_file, u"");
}

TEST_F(RunningProgramsTest, SayIfAProgramHasAnotherParent)
{
    EXPECT_EQ(start(500, 100, me, u"d.exe", u"d.exe", 200), me);
    EXPECT_EQ(last.parent_file, disk(u"Windows\\explorer.exe"));
    EXPECT_EQ(last.real_parent_file, disk(u"a\\editor.exe"));
}

TEST_F(RunningProgramsTest, KnowWhetherACommandIsCut)
{
    EXPECT_EQ(start(500, 100, me, u"d.exe", std::u16string(1023, u'a')), me);
    EXPECT_FALSE(last.is_cut);
    EXPECT_EQ(start(500, 100, me, u"d.exe", std::u16string(1024, u'a')), me);
    EXPECT_TRUE(last.is_cut);
}

TEST_F(RunningProgramsTest, LeaveOutLibrariesThatOnlyWindowsCanChange)
{
    EXPECT_FALSE(loads(200, disk(u"Windows\\System32\\kernel32.dll")));
    EXPECT_FALSE(loads(200, disk(u"WINDOWS\\SYSTEM32\\kernel32.dll")));
    EXPECT_FALSE(loads(200, disk(u"Windows\\SysWOW64\\kernel32.dll")));
    EXPECT_FALSE(loads(200, disk(u"Windows\\WinSxS\\amd64_x\\comctl32.dll")));
    EXPECT_FALSE(loads(200, disk(u"Windows\\assembly\\a\\b.dll")));

    EXPECT_TRUE(loads(200, disk(u"a\\plugin.dll")));
    EXPECT_TRUE(loads(200, disk(u"Program Files\\a\\b.dll")));
    EXPECT_TRUE(loads(200, disk(u"Windows\\Temp\\b.dll")));
    EXPECT_TRUE(loads(200, disk(u"Windows\\System32\\spool\\drivers\\color\\b.dll")));
    EXPECT_TRUE(loads(200, disk(u"Windows\\System32\\Tasks\\b.dll")));
    EXPECT_TRUE(loads(200, disk(u"Windows2\\System32\\b.dll")));
    EXPECT_TRUE(loads(200, u"\\Device\\CdRom0\\Windows\\System32\\b.dll"));
    EXPECT_TRUE(loads(200, u""));
}

TEST_F(RunningProgramsTest, ForgetAProgramThatHasEnded)
{
    programs.has_ended({.process = 200});
    EXPECT_FALSE(loads(200, disk(u"a\\plugin.dll")));
    EXPECT_EQ(programs.programs_of(me).size(), 1U);

    // Windows uses its number again.
    EXPECT_EQ(start(200, 100, me, u"z.exe", u"z.exe"), me);
    EXPECT_EQ(last.file, disk(u"z.exe"));
}

TEST_F(RunningProgramsTest, GiveAListToANewListener)
{
    const std::vector<ProgramNews> news = programs.programs_of(me);
    ASSERT_EQ(news.size(), 2U);
    const ProgramStarted& explorer = std::get<ProgramStarted>(news[0]);
    EXPECT_EQ(explorer.file, disk(u"Windows\\explorer.exe"));
    EXPECT_EQ(explorer.command, u"C:\\Windows\\Explorer.EXE");
    EXPECT_EQ(explorer.time, 0U); // Windows doesn't say when it has started
    EXPECT_EQ(std::get<ProgramStarted>(news[1]).command, u"editor.exe b.txt");

    programs.forget_all();
    EXPECT_TRUE(programs.programs_of(me).empty());
}

// A program without a file can't do anything yet, and the list would be wrong about it.
TEST_F(RunningProgramsTest, WaitUntilTheFileIsKnown)
{
    programs.has_started({.process = 300, .parent = 100, .user = me}, 100, 5000);
    EXPECT_EQ(programs.programs_of(me).size(), 2U);
    EXPECT_FALSE(loads(301, disk(u"a.dll")));
}

// Here, the list from Windows had no fitting name for the program.
TEST_F(RunningProgramsTest, DontTakeALibraryForTheProgram)
{
    programs.was_running({.process = 300, .parent = 100, .user = me, .name = "a.exe"});
    EXPECT_FALSE(programs.had_loaded({300, disk(u"b.exe")}));
    EXPECT_TRUE(loads(300, disk(u"c.dll")));
    EXPECT_EQ(programs.programs_of(me).size(), 2U);
}

} // namespace
