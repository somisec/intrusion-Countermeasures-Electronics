// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/misleading_name.h"

#include <gtest/gtest.h>

#include <string>
#include <string_view>

namespace {

using ice::FileType;
using ice::misleading_name;

std::string program(std::string_view name)
{
    return misleading_name(FileType::windows_program, name);
}

std::string other(std::string_view name)
{
    return misleading_name(FileType::unknown, name);
}

bool has(const std::string& text, std::string_view part)
{
    return text.find(part) != std::string::npos;
}

TEST(MisleadingName, FindsAProgramThatClaimsToBeSomethingElse)
{
    EXPECT_EQ(program("holiday.jpg"), "it's a Windows program, but it has the name of a picture");
    EXPECT_TRUE(has(program("Holiday.JPG"), "a picture"));
    EXPECT_TRUE(has(program("invoice.pdf"), "a document"));
    EXPECT_TRUE(has(program("song.mp3"), "music"));
    EXPECT_TRUE(has(program("update.zip"), "an archive"));
    EXPECT_TRUE(has(program("setup.log"), "a log"));

    for (const char* const name : {"holiday.jpg", "invoice.pdf", "song.mp3", "update.zip"}) {
        EXPECT_EQ(other(name), "") << name;
        EXPECT_EQ(misleading_name(FileType::shortcut, name), "") << name;
    }
}

// A shortcut never shows its ending.
TEST(MisleadingName, FindsACommandWithTheNameOfADocument)
{
    ice::FileReport report;
    report.type = FileType::shortcut;
    report.shortcut = {.targets = {"C:\\Windows\\System32\\cmd.exe"}};
    EXPECT_EQ(misleading_name(report, "Invoice.PDF.lnk"),
              "Windows hides the end of its name, .lnk, so it looks like a document. But opening "
              "it runs a command");
    EXPECT_TRUE(has(misleading_name(report, "photo.jpg      .lnk"), "a picture"));
    EXPECT_EQ(misleading_name(report, "Command Prompt.lnk"), "");
    EXPECT_EQ(misleading_name(report, "invoice.pdf"), ""); // a double-click doesn't open it

    // Windows makes these for the list of recent files.
    report.shortcut->targets = {"C:\\Users\\a\\invoice.pdf"};
    EXPECT_EQ(misleading_name(report, "invoice.pdf.lnk"), "");
    report.shortcut.reset();
    EXPECT_EQ(misleading_name(report, "invoice.pdf.lnk"), "");

    // For every other file, it's the same as without a report.
    report.type = FileType::windows_program;
    EXPECT_EQ(misleading_name(report, "photo.jpg"), program("photo.jpg"));
}

// Some programs keep their files in themselves, and then they are an archive as well.
TEST(MisleadingName, AcceptsAProgramThatIsAnArchiveToo)
{
    EXPECT_EQ(misleading_name(FileType::windows_program, "library.zip", true), "");
    EXPECT_NE(misleading_name(FileType::windows_program, "library.zip", false), "");
    EXPECT_NE(misleading_name(FileType::windows_program, "library.jpg", true), "");
}

// Windows leaves out the last ending in its windows, unless somebody has changed that.
TEST(MisleadingName, FindsASecondEnding)
{
    EXPECT_EQ(program("invoice.pdf.exe"),
              "Windows normally hides the end of its name, .exe, so it looks like a document. But "
              "opening it runs a program");
    for (const char* const name :
         {"Invoice.PDF.EXE", "photo.jpeg.scr", "table.xlsx.com", "film.mp4.pif",
          "invoice.pdf                                                                  .exe",
          "invoice.pdf______________.exe", "invoice.pdf (1).exe", "invoice.pdf (12) .exe",
          "a.b.c.pdf.exe"}) {
        EXPECT_NE(program(name), "") << name;
        EXPECT_EQ(other(name), "") << name; // this can't run
    }
    // For a script, there's no way to tell from the first bytes.
    for (const char* const name : {"invoice.pdf.bat", "photo.jpg.vbs", "report.docx.hta",
                                   "table.xls.cmd", "invoice.pdf.msi", "text.txt.wsf"}) {
        EXPECT_NE(other(name), "") << name;
    }
}

TEST(MisleadingName, FindsACharacterThatTurnsTheNameAround)
{
    // People see "photo_exe.jpg".
    const std::string name = "photo_\u202Egpj.exe";
    EXPECT_EQ(program(name), "an invisible character turns the end of its name around, to hide "
                             "that it's really .exe");
    EXPECT_EQ(other(name), program(name));
    for (const char* const more :
         {"photo_\u202Egpj.SCR", "photo_\u202Egpj.js", "\u202Efdp.bat", "a\u202Efdp.lnk"}) {
        EXPECT_NE(other(more), "") << more;
    }
    // Harmless, because nothing runs.
    EXPECT_EQ(other("\u202Eabc.txt"), "");
    EXPECT_EQ(other("\u202Eabc"), "");
    EXPECT_NE(program("\u202Eabc"), "");
}

// All of these are real names, or could be.
TEST(MisleadingName, LeavesNormalNamesAlone)
{
    for (const char* const name : {"setup.exe",
                                   "PortableGit-2.55.0-64-bit.7z.exe",
                                   "Company.Html.exe",
                                   "wkhtmltopdf.exe",
                                   "pdf.exe",
                                   "jpg.dll",
                                   "kernel32.dll",
                                   "driver.sys",
                                   "library.node",
                                   "data.bin",
                                   "a.tmp",
                                   "cache.dat",
                                   "setup.exe.bak",
                                   "program",
                                   "",
                                   ".",
                                   ".exe",
                                   "..exe",
                                   " .exe",
                                   "(1).exe",
                                   ").exe",
                                   "1).exe",
                                   "pdf (1).exe",
                                   "holiday.jpg.dll",
                                   "Документ.exe",
                                   "請求書.exe"}) {
        EXPECT_EQ(program(name), "") << name;
        EXPECT_EQ(other(name), "") << name;
    }
    for (const char* const name :
         {"invoice.pdf.lnk", "table.xls.js", "letter.docx", "archive.tar.gz", "npm.cmd", "run.bat",
          "invoice.pdf.txt", "mimikatz.exe.txt", "صورة.jpg", "\u200Fשלום.docx"}) {
        EXPECT_EQ(other(name), "") << name;
    }
}

// Nobody can look into a file with a password. But its name can still lie.
TEST(MisleadingName, KnowsWhichNamesPromiseAProgram)
{
    for (const char* const name : {"setup.exe", "invoice.pdf.EXE", "a.scr", ".com"}) {
        EXPECT_EQ(ice::type_from_name(name), FileType::windows_program) << name;
    }
    for (const char* const name :
         {"holiday.jpg", "library.dll", "run.bat", "exe", "a.exe.txt", ""}) {
        EXPECT_EQ(ice::type_from_name(name), FileType::unknown) << name;
    }
}

TEST(MisleadingName, OnlyNeedsTheLastNameInAnArchive)
{
    EXPECT_EQ(ice::last_name_of("setup.exe"), "setup.exe");
    EXPECT_EQ(ice::last_name_of("folder/more/setup.exe"), "setup.exe");
    EXPECT_EQ(ice::last_name_of("folder\\more\\setup.exe"), "setup.exe"); // some programs do that
    EXPECT_EQ(ice::last_name_of("a/inner.zip > setup.exe"), "setup.exe");
    EXPECT_EQ(ice::last_name_of("inner.zip > a/b\\setup.exe"), "setup.exe");
    EXPECT_EQ(ice::last_name_of("folder/"), "");
}

} // namespace
