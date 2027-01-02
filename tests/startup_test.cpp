// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/startup.h"

#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "startup_places.h"

#include "temp_folder.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace {

using ice::platform::FileFinder;
using ice::platform::RegistryRoot;
using ice::platform::StartsWith;
using ice::platform::StartupEntry;
using ice::platform::StartupList;

// Every test gets two empty keys: one in the place of HKEY_LOCAL_MACHINE, and one in the place of
// HKEY_CURRENT_USER. So nothing ever gets into the real places.
class Startup : public TempFolder {
protected:
    Startup()
        : path_(L"Software\\" + folder().filename().native()), machine_(new_root(L"machine")),
          user_(new_root(L"user"))
    {
    }

    ~Startup() override
    {
        RegCloseKey(machine_.key);
        RegCloseKey(user_.key);
        RegDeleteTreeW(HKEY_CURRENT_USER, path_.c_str());
        RegDeleteKeyW(HKEY_CURRENT_USER, path_.c_str());
    }

    static void set(const RegistryRoot& root, const std::wstring& key, const std::wstring& name,
                    const std::wstring& text, DWORD type = REG_SZ)
    {
        EXPECT_EQ(RegSetKeyValueW(root.key, key.c_str(), name.c_str(), type, text.c_str(),
                                  static_cast<DWORD>((text.size() + 1) * sizeof(wchar_t))),
                  ERROR_SUCCESS);
    }

    static void set(const RegistryRoot& root, const std::wstring& key, const std::wstring& name,
                    DWORD number)
    {
        EXPECT_EQ(RegSetKeyValueW(root.key, key.c_str(), name.c_str(), REG_DWORD, &number,
                                  sizeof(number)),
                  ERROR_SUCCESS);
    }

    [[nodiscard]] StartupList read_places() const
    {
        StartupList list;
        read_registry_places(machine_, machine_, list);
        read_registry_places(user_, machine_, list);
        return list;
    }

    [[nodiscard]] StartupList read_services() const
    {
        StartupList list;
        ice::platform::read_services(machine_, list);
        return list;
    }

    // The names of the signs in an entry.
    [[nodiscard]] static std::vector<std::string> tricks(const StartupEntry& entry)
    {
        std::vector<std::string> names;
        for (const ice::RuleInfo& trick : entry.tricks) {
            EXPECT_FALSE(trick.description.empty());
            names.push_back(trick.name);
        }
        return names;
    }

    // A program that exists, as Windows would write it into a command.
    const std::filesystem::path program_ = write(L"a.exe", "");
    const std::wstring command_ = ice::platform::to_utf16(ice::platform::to_display(program_));

private:
    [[nodiscard]] RegistryRoot new_root(const std::wstring& name) const
    {
        HKEY key = nullptr;
        EXPECT_EQ(RegCreateKeyExW(HKEY_CURRENT_USER, (path_ + L'\\' + name).c_str(), 0, nullptr, 0,
                                  KEY_ALL_ACCESS, nullptr, &key, nullptr),
                  ERROR_SUCCESS);
        return {.key = key,
                .name = name == L"user" ? "HKCU" : "HKLM",
                .files = FileFinder(),
                .is_user = name == L"user"};
    }

    const std::wstring path_;

protected:
    const RegistryRoot machine_;
    const RegistryRoot user_;
};

TEST_F(Startup, KnowsThePlacesInTheRegistry)
{
    struct Place {
        bool is_user;
        const wchar_t* key;
        const wchar_t* value;
        StartsWith when;
    };
    const std::vector<Place> places{
        {false, LR"(Software\Microsoft\Windows\CurrentVersion\Run)", L"App", StartsWith::sign_in},
        {false, LR"(Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run)", L"Old",
         StartsWith::sign_in},
        {false, LR"(Software\Microsoft\Windows\CurrentVersion\RunOnce)", L"!App",
         StartsWith::sign_in},
        {false, LR"(Software\Microsoft\Windows\CurrentVersion\RunOnceEx\0001)", L"1",
         StartsWith::sign_in},
        {false, LR"(Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run)", L"App",
         StartsWith::sign_in},
        {false, LR"(Software\Microsoft\Windows NT\CurrentVersion\Winlogon)", L"Userinit",
         StartsWith::sign_in},
        {false, LR"(Software\Microsoft\Windows NT\CurrentVersion\Winlogon)", L"Shell",
         StartsWith::sign_in},
        {false, LR"(Software\Microsoft\Active Setup\Installed Components\{1})", L"StubPath",
         StartsWith::sign_in},
        {false, LR"(Software\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Startup\0\0)",
         L"Script", StartsWith::sign_in},
        {false, LR"(System\CurrentControlSet\Control\Terminal Server\Wds\rdpwd)",
         L"StartupPrograms", StartsWith::sign_in},
        {false, LR"(System\CurrentControlSet\Control\SafeBoot)", L"AlternateShell",
         StartsWith::sign_in},
        {false, LR"(System\CurrentControlSet\Control\Session Manager)", L"BootExecute",
         StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Control\Lsa)", L"Notification Packages",
         StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Control\Lsa\OSConfig)", L"Security Packages",
         StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Control\SecurityProviders)", L"SecurityProviders",
         StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Control\Print\Monitors\A)", L"Driver",
         StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Services\W32Time\TimeProviders\A)", L"DllName",
         StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Control\LsaExtensionConfig\LsaSrv)", L"Extensions",
         StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Services\NTDS)", L"LsaDbExtPt", StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Control\BootVerificationProgram)", L"ImagePath",
         StartsWith::windows},
        {false, LR"(System\CurrentControlSet\Control\Session Manager\AppCertDlls)", L"A",
         StartsWith::program},
        {false, LR"(System\CurrentControlSet\Control\Session Manager\Environment)",
         L"DOTNET_STARTUP_HOOKS", StartsWith::program},
        {false, LR"(System\CurrentControlSet\Services\WinSock2\Parameters)", L"AutodialDLL",
         StartsWith::program},
        {false, LR"(System\CurrentControlSet\Control\Terminal Server\AddIns\A)", L"Path",
         StartsWith::program},
        {false, LR"(Software\Microsoft\Terminal Server Client)", L"ClxDllPath",
         StartsWith::program},
        {false, LR"(Software\Microsoft\Windows NT\CurrentVersion\AeDebug)", L"Debugger",
         StartsWith::time_or_event},
        {false, LR"(Software\Microsoft\Windows\Windows Error Reporting\Hangs)", L"Debugger",
         StartsWith::time_or_event},
        {false, LR"(Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\A)", L"StartExe",
         StartsWith::time_or_event},
        {false, LR"(Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\b)",
         L"Debugger", StartsWith::program},
        {false, LR"(Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\b)",
         L"MonitorProcess", StartsWith::program},
        {false, LR"(Software\Microsoft\NetSh)", L"A", StartsWith::program},
        {true, LR"(Software\Microsoft\Windows\CurrentVersion\Run)", L"App", StartsWith::sign_in},
        {true, LR"(Software\Microsoft\Windows\CurrentVersion\RunOnce)", L"App",
         StartsWith::sign_in},
        {true, LR"(Software\Microsoft\Windows\CurrentVersion\Policies\System)", L"Shell",
         StartsWith::sign_in},
        {true, LR"(Software\Microsoft\Windows NT\CurrentVersion\Winlogon)", L"Shell",
         StartsWith::sign_in},
        {true, LR"(Software\Microsoft\Windows NT\CurrentVersion\Windows)", L"Load",
         StartsWith::sign_in},
        {true, L"Environment", L"UserInitMprLogonScript", StartsWith::sign_in},
        {true, L"Environment", L"COR_PROFILER_PATH", StartsWith::program},
        {true, LR"(Software\Microsoft\Terminal Server Client\Default\AddIns\A)", L"Name",
         StartsWith::program},
        {true, LR"(Software\Microsoft\Office test\Special\Perf)", L"", StartsWith::program},
        {true, LR"(Control Panel\Desktop)", L"SCRNSAVE.EXE", StartsWith::time_or_event},
    };
    for (const Place& place : places) {
        set(place.is_user ? user_ : machine_, place.key, place.value, command_);
    }
    const StartupList list = read_places();
    EXPECT_EQ(list.entries.size(), places.size());
    EXPECT_TRUE(list.unreadable.empty());
    for (const Place& place : places) {
        const std::string where =
            (place.is_user ? "HKCU\\" : "HKLM\\") + ice::platform::to_utf8(place.key);
        const auto is_this_one = [&](const StartupEntry& entry) {
            return entry.place == where && entry.when == place.when &&
                   entry.files == std::vector{program_} && entry.tricks.empty() && entry.is_on;
        };
        EXPECT_TRUE(std::ranges::any_of(list.entries, is_this_one)) << where;
    }
}

TEST_F(Startup, IsEmptyWithoutAnEntry)
{
    // Windows has settings in the same place as programs.
    set(machine_, LR"(Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\keys)",
        L"StartExe", L"4");
    EXPECT_TRUE(read_places().entries.empty());
    EXPECT_TRUE(read_places().unreadable.empty());
}

TEST_F(Startup, SplitsListsOfProgramsAndLibraries)
{
    const std::filesystem::path other = write(L"b,c/d.exe", "");
    const std::wstring winlogon = LR"(Software\Microsoft\Windows NT\CurrentVersion\Winlogon)";
    set(machine_, winlogon, L"Userinit",
        command_ + L"  , \"" + ice::platform::to_utf16(ice::platform::to_display(other)) +
            L"\" -x,");
    set(machine_, LR"(System\CurrentControlSet\Control\Lsa)", L"Security Packages",
        std::wstring(L"\"\"\0kernel32\0no-such-package\0", 29), REG_MULTI_SZ);

    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 4U);
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
    EXPECT_EQ(list.entries[1].files, std::vector{other});
    EXPECT_EQ(list.entries[2].command, "kernel32");
    EXPECT_EQ(list.entries[2].files.size(), 1U);
    EXPECT_EQ(list.entries[3].command, "no-such-package");
    EXPECT_TRUE(list.entries[3].files.empty());

    // In a list, a blank belongs to the name. In a normal text, it's between two names.
    set(machine_, LR"(System\CurrentControlSet\Control\Lsa)", L"Security Packages",
        std::wstring(L"one two\0", 9), REG_MULTI_SZ);
    set(machine_, LR"(System\CurrentControlSet\Control\SecurityProviders)", L"SecurityProviders",
        L"three,  four five");
    std::vector<std::string> names;
    for (const StartupEntry& entry : read_places().entries) {
        if (entry.when == StartsWith::windows) {
            names.push_back(entry.command);
        }
    }
    EXPECT_EQ(names, (std::vector<std::string>{"one two", "three", "four", "five"}));
}

TEST_F(Startup, ReadsPathsWithBlanks)
{
    const std::filesystem::path library = write(L"b c.dll", "");
    const std::wstring path = ice::platform::to_utf16(ice::platform::to_display(library));
    set(user_, L"Environment", L"DOTNET_STARTUP_HOOKS", path + L';' + command_);
    set(user_, LR"(Software\Microsoft\Windows\CurrentVersion\RunOnceEx\1)", L"1",
        path + L"|Run|a b");
    set(user_, LR"(Software\Microsoft\Windows\CurrentVersion\RunOnceEx\1)", L"2", L"||" + path);
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 4U);
    EXPECT_EQ(list.entries[0].files, std::vector{library});
    EXPECT_EQ(list.entries[1].files, std::vector{library});
    EXPECT_EQ(list.entries[2].files, std::vector{library});
    EXPECT_EQ(list.entries[3].files, std::vector{program_});
}

// These have a folder of their own.
TEST_F(Startup, FindsPrintProcessors)
{
    set(machine_,
        LR"(System\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\A)",
        L"Driver", LR"(..\..\..\kernel32.dll)");
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 1U);
    ASSERT_EQ(list.entries[0].files.size(), 1U);
    EXPECT_EQ(list.entries[0].files[0].filename(), L"kernel32.dll");
}

TEST_F(Startup, KnowsWhenTheSetupRuns)
{
    set(machine_, LR"(System\Setup)", L"CmdLine", command_);
    EXPECT_FALSE(read_places().entries.at(0).is_on);
    set(machine_, LR"(System\Setup)", L"SetupType", 2);
    EXPECT_TRUE(read_places().entries.at(0).is_on);
}

// Anaconda uses this one, for example. It isn't a program, but a line for cmd.exe.
TEST_F(Startup, ReadsTheCommandForEveryConsole)
{
    set(user_, LR"(Software\Microsoft\Command Processor)", L"AutoRun",
        L"if exist \"" + command_ + L"\" \"" + command_ + L'"');
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 1U);
    EXPECT_EQ(list.entries[0].when, StartsWith::program);
    ASSERT_EQ(list.entries[0].files.size(), 2U);
    EXPECT_EQ(list.entries[0].files[1], program_);
}

TEST_F(Startup, SeesWhatTheUserHasTurnedOff)
{
    const std::wstring windows = LR"(Software\Microsoft\Windows\CurrentVersion\)";
    for (const wchar_t* const name : {L"on", L"off", L"never touched"}) {
        set(user_, windows + L"Run", name, command_);
    }
    const auto approve = [&](const wchar_t* name, std::uint8_t state) {
        const std::vector<std::uint8_t> bytes{state, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        RegSetKeyValueW(user_.key, (windows + LR"(Explorer\StartupApproved\Run)").c_str(), name,
                        REG_BINARY, bytes.data(), static_cast<DWORD>(bytes.size()));
    };
    approve(L"on", 2);
    approve(L"off", 3);
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 3U);
    for (const StartupEntry& entry : list.entries) {
        EXPECT_EQ(entry.is_on, entry.name != "off") << entry.name;
    }

    // Task Manager can't turn off this one, so the same name means nothing here.
    set(user_, windows + L"RunOnce", L"off", command_);
    EXPECT_TRUE(read_places().entries.back().is_on);

    const std::wstring nt = LR"(Software\Microsoft\Windows NT\CurrentVersion\Windows)";
    set(machine_, nt, L"AppInit_DLLs", command_);
    EXPECT_FALSE(read_places().entries.front().is_on);
    set(machine_, nt, L"LoadAppInit_DLLs", 1);
    EXPECT_TRUE(read_places().entries.front().is_on);
}

TEST_F(Startup, FindsTricksInCommands)
{
    const std::wstring key = LR"(Software\Microsoft\Windows\CurrentVersion\Run)";
    set(user_, key, L"App", std::wstring(L"wscript.exe //E:vbs") + L"cript C:\\photo.jpg");
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 1U);
    EXPECT_EQ(tricks(list.entries[0]), std::vector<std::string>{"disguised_script"});
}

// Windows starts no command that is longer than 32,767 letters. So a huge one is only there to keep
// ICE busy, and it shouldn't hide the others.
TEST_F(Startup, GetsAlongWithHugeValues)
{
    const std::wstring key = LR"(Software\Microsoft\Windows\CurrentVersion\Run)";
    set(user_, key, L"a", command_ + L' ' + std::wstring(20'000, L'x'));
    set(user_, key, L"b", command_ + L' ' + std::wstring(1'000'000, L'x'));
    set(user_, key, L"c", command_);
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 2U);
    EXPECT_EQ(list.entries[0].command.size(), command_.size() + 20'001);
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
    EXPECT_EQ(list.entries[1].name, "c");
}

// Windows shows some keys in two places, and the settings for programs are one of them.
TEST_F(Startup, ShowsTheSameEntryOnlyOnce)
{
    const std::wstring run = LR"(Microsoft\Windows\CurrentVersion\Run)";
    set(machine_, L"Software\\" + run, L"App", command_);
    set(machine_, L"Software\\" + run, L"Other", command_ + L" -new");
    set(machine_, LR"(Software\WOW6432Node\)" + run, L"App", command_);
    set(machine_, LR"(Software\WOW6432Node\)" + run, L"Other", command_ + L" -old");
    std::vector<std::string> commands;
    for (const StartupEntry& entry : read_places().entries) {
        commands.push_back(entry.command);
    }
    const std::string command = ice::platform::to_utf8(command_);
    EXPECT_EQ(commands, (std::vector<std::string>{command, command + " -new", command + " -old"}));
}

// Windows ignores these.
TEST_F(Startup, DoesNotReadPlacesThatMeanNothing)
{
    set(machine_, L"Environment", L"UserInitMprLogonScript", command_);
    set(user_, LR"(Software\Microsoft\Active Setup\Installed Components\{1})", L"StubPath",
        command_);
    set(user_, LR"(Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run)", L"App", command_);
    EXPECT_TRUE(read_places().entries.empty());
}

// The lock screen has a button for these, and there they run with all rights.
TEST_F(Startup, FindsAWayAroundThePassword)
{
    const std::wstring key =
        LR"(Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\)";
    set(machine_, key + L"SetHC.exe", L"Debugger", command_);
    set(machine_, key + L"taskmgr.exe", L"Debugger", command_);
    for (const StartupEntry& entry : read_places().entries) {
        EXPECT_EQ(entry.tricks.size(), entry.name == "SetHC.exe" ? 1U : 0U) << entry.name;
    }
}

TEST_F(Startup, FindsWhatStartsInsteadOfAnyProgram)
{
    const std::wstring classes = LR"(Software\Classes\)";
    const std::wstring open = LR"(\shell\open\command)";
    set(machine_, classes + L"exefile" + open, L"", LR"("%1" %*)");
    set(machine_, classes + L".exe", L"", L"exefile");
    EXPECT_TRUE(read_places().entries.empty());

    set(user_, classes + L"scrfile" + open, L"", command_ + LR"( "%1")");
    set(user_, classes + L".exe", L"", L"other");
    set(user_, classes + L"other" + open, L"", command_ + LR"( "%1" %*)");
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 2U);
    for (const StartupEntry& entry : list.entries) {
        EXPECT_EQ(entry.files, std::vector{program_});
        EXPECT_EQ(tricks(entry), std::vector<std::string>{"every_program"});
    }
    set(machine_, classes + L"exefile" + open, L"", command_ + LR"( "%1" %*)");
    EXPECT_EQ(read_places().entries.size(), 3U);
}

TEST_F(Startup, FindsAWayToMoreRights)
{
    const std::wstring open = LR"(\shell\open\command)";
    set(machine_, LR"(Software\Classes\mscfile)" + open, L"", LR"(mmc.exe "%1" %*)");
    set(user_, LR"(Software\Classes\mscfile)" + open, L"", LR"(mmc.exe "%1" %*)");
    EXPECT_TRUE(read_places().entries.empty());

    set(user_,
        LR"(Software\Classes\ms-set)"
        L"tings" +
            open,
        L"", command_);
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 1U);
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
    EXPECT_EQ(tricks(list.entries[0]), std::vector<std::string>{"stolen_rights"});
}

TEST_F(Startup, FindsAFakeFolderOfWindows)
{
    set(user_, L"Environment", L"windir", L"cmd /c start x & rem ");
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 1U);
    EXPECT_EQ(tricks(list.entries[0]), std::vector<std::string>{"fake_windows_folder"});
}

// The editor for the registry stops at a zero. So it doesn't show this name, and can't delete it.
TEST_F(Startup, SeesANameWithAZero)
{
    struct Text {
        USHORT length;
        USHORT capacity;
        wchar_t* text;
    };
    using SetValue = LONG(WINAPI*)(HANDLE, Text*, ULONG, ULONG, void*, ULONG);
    const auto set_value = reinterpret_cast<SetValue>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetValueKey")));
    ASSERT_NE(set_value, nullptr);

    HKEY key = nullptr;
    ASSERT_EQ(RegCreateKeyW(user_.key, LR"(Software\Microsoft\Windows\CurrentVersion\Run)", &key),
              ERROR_SUCCESS);
    std::wstring name(L"\0hidden", 7);
    Text text{static_cast<USHORT>(name.size() * sizeof(wchar_t)),
              static_cast<USHORT>(name.size() * sizeof(wchar_t)), name.data()};
    std::wstring command = command_;
    EXPECT_EQ(set_value(key, &text, 0, REG_SZ, command.data(),
                        static_cast<ULONG>((command.size() + 1) * sizeof(wchar_t))),
              0);
    RegCloseKey(key);

    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 1U);
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
    EXPECT_EQ(tricks(list.entries[0]), std::vector<std::string>{"hidden_name"});
}

TEST_F(Startup, ReadsServicesAndDrivers)
{
    const std::wstring services = LR"(System\CurrentControlSet\Services\)";
    set(machine_, services + L"app", L"Type", SERVICE_WIN32_OWN_PROCESS);
    set(machine_, services + L"app", L"Start", SERVICE_AUTO_START);
    set(machine_, services + L"app", L"ImagePath", command_ + L" -service", REG_EXPAND_SZ);
    set(machine_, services + L"app", L"DisplayName", L"An app");
    set(machine_, services + L"app", L"FailureCommand", L"cmd /c exit");

    set(machine_, services + L"driver", L"Type", SERVICE_KERNEL_DRIVER);
    set(machine_, services + L"driver", L"Start", SERVICE_DISABLED);
    set(machine_, services + L"driver", L"ImagePath", LR"(\??\)" + command_);
    set(machine_, services + L"driver", L"DisplayName", LR"(@%SystemRoot%\system32\a.dll,-1)");

    set(machine_, services + L"shared", L"Type", SERVICE_WIN32_SHARE_PROCESS);
    set(machine_, services + L"shared", L"ImagePath",
        LR"(%SystemRoot%\system32\svchost.exe -k netsvcs)", REG_EXPAND_SZ);
    set(machine_, services + LR"(shared\Parameters)", L"ServiceDll", command_, REG_EXPAND_SZ);

    set(machine_, services + L"only settings", L"Description", L"Not a service");
    set(machine_, services + L"wrong kind", L"Type", L"16");

    const StartupList list = read_services();
    ASSERT_EQ(list.entries.size(), 4U);
    EXPECT_EQ(list.entries[0].name, "An app");
    EXPECT_EQ(list.entries[0].when, StartsWith::windows);
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
    EXPECT_EQ(list.entries[0].place, R"(HKLM\System\CurrentControlSet\Services\app)");
    EXPECT_TRUE(list.entries[0].is_on);
    EXPECT_EQ(list.entries[1].when, StartsWith::time_or_event);
    EXPECT_TRUE(list.entries[1].is_only_a_command);
    EXPECT_TRUE(list.entries[1].is_on);
    EXPECT_EQ(list.entries[2].name, "driver");
    EXPECT_EQ(list.entries[2].when, StartsWith::driver);
    EXPECT_EQ(list.entries[2].files, std::vector{program_});
    EXPECT_FALSE(list.entries[2].is_on);
    ASSERT_EQ(list.entries[3].files.size(), 2U);
    EXPECT_EQ(list.entries[3].files[1], program_);
}

// Windows looks for classes of the user first. So one with the same number as a class of Windows
// takes its place, in every program of this user.
TEST_F(Startup, FindsClassesThatTakeThePlaceOfOthers)
{
    const std::wstring classes = LR"(Software\Classes\CLSID\)";
    set(machine_, classes + L"{1}", L"", L"A class of Windows");
    set(machine_, classes + LR"({1}\InprocServer32)", L"", LR"(C:\Windows\a.dll)");
    set(machine_, classes + LR"({2}\InprocServer32)", L"", LR"(C:\Windows\b.dll)");
    set(user_, classes + LR"({1}\InprocServer32)", L"", command_);
    set(user_, classes + LR"({2}\InprocServer32)", L"", LR"(c:\windows\B.dll)");
    set(user_, classes + LR"({3}\InprocServer32)", L"", command_);

    // This one takes another way to the same place.
    set(machine_, classes + LR"({4}\InprocServer32)", L"", LR"(C:\Windows\d.dll)");
    set(user_, classes + LR"({4}\TreatAs)", L"", L"{3}");

    StartupList list;
    read_replaced_classes(user_, machine_, list);
    ASSERT_EQ(list.entries.size(), 2U);
    EXPECT_EQ(list.entries[0].name, "A class of Windows");
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
    EXPECT_EQ(list.entries[1].name, "{4}");
    EXPECT_EQ(list.entries[1].files, std::vector{program_});

    // And this one is a script, so the library alone says nothing.
    const std::filesystem::path script = write(L"a.sct", "");
    set(machine_, classes + LR"({5}\InprocServer32)", L"", LR"(C:\Windows\e.dll)");
    set(user_, classes + LR"({5}\InprocServer32)", L"", LR"(C:\Windows\System32\scrobj.dll)");
    set(user_, classes + LR"({5}\ScriptletURL)", L"",
        ice::platform::to_utf16(ice::platform::to_display(script)));
    list.entries.clear();
    read_replaced_classes(user_, machine_, list);
    ASSERT_EQ(list.entries.size(), 3U);
    EXPECT_EQ(list.entries[2].files.back(), script);
    EXPECT_EQ(tricks(list.entries[2]), std::vector<std::string>{"disguised_script"});

    EXPECT_EQ(command_of_class(L"{1}", &user_, machine_), ice::platform::to_utf8(command_));
    EXPECT_EQ(command_of_class(L"{1}", nullptr, machine_), R"(C:\Windows\a.dll)");
    EXPECT_EQ(command_of_class(L"{6}", &user_, machine_), "");
}

TEST_F(Startup, ReadsTheStartupFolder)
{
    write(L"startup/desktop.ini", "");
    const std::filesystem::path script = write(L"startup/a.cmd", "");
    write(L"startup/folder/b.cmd", "");
    write(L"startup/My app.LNK", "");
    StartupList list;
    read_startup_folder(in_folder(L"startup"), user_, list);
    read_startup_folder(in_folder(L"no such folder"), user_, list);
    read_startup_folder({}, user_, list);
    EXPECT_TRUE(list.unreadable.empty());
    ASSERT_EQ(list.entries.size(), 2U);
    std::ranges::sort(list.entries, {}, &StartupEntry::name);
    EXPECT_EQ(list.entries[0].name, "My app"); // Windows shows it like that
    EXPECT_EQ(list.entries[1].name, "a.cmd");
    EXPECT_EQ(list.entries[1].files, std::vector{script});
    EXPECT_TRUE(list.entries[1].is_from_others);
    EXPECT_TRUE(list.entries[1].is_on);

    const std::vector<std::uint8_t> off{3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    RegSetKeyValueW(
        user_.key,
        LR"(Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder)",
        L"a.cmd", REG_BINARY, off.data(), static_cast<DWORD>(off.size()));
    StartupList second;
    read_startup_folder(in_folder(L"startup"), user_, second);
    for (const StartupEntry& entry : second.entries) {
        EXPECT_EQ(entry.is_on, entry.name != "a.cmd") << entry.name;
    }

    // ICE never connects to another computer, so it has to say that it left this one out.
    read_startup_folder(LR"(\\server\share\Startup)", user_, list);
    EXPECT_EQ(list.entries.size(), 2U);
    EXPECT_EQ(list.unreadable, std::vector<std::string>{R"(\\server\share\Startup)"});
}

TEST_F(Startup, SaysWhatNobodyHasChecked)
{
    const std::wstring key = LR"(Software\Microsoft\Windows\CurrentVersion\Run)";
    const auto only_entry = [&](const std::wstring& command) {
        set(user_, key, L"App", command);
        return read_places().entries.at(0);
    };
    // Windows vouches for cmd.exe, but not for what it does here.
    EXPECT_TRUE(only_entry(L"cmd.exe /c echo 1").is_only_a_command);
    EXPECT_FALSE(only_entry(L"cmd.exe").is_only_a_command);
    EXPECT_FALSE(only_entry(L"cmd.exe /c " + command_).is_only_a_command);
    EXPECT_FALSE(only_entry(command_ + L" /c").is_only_a_command);
    EXPECT_FALSE(only_entry(LR"(%windir%\system32\msiexec.exe /V)").is_only_a_command);
    EXPECT_TRUE(only_entry(L"msiexec.exe /x {1}").is_only_a_command);

    EXPECT_TRUE(only_entry(LR"(\\server\share\a.exe)").is_elsewhere);
    EXPECT_TRUE(only_entry(LR"(rundll32 \\server\share\a.dll,Run)").is_elsewhere);
    EXPECT_TRUE(only_entry(LR"(cmd /c type C:\a.txt \\server\share\a)").is_elsewhere);
    EXPECT_TRUE(only_entry(command_ + LR"( C:\a.txt \\server\share\a.exe)").is_elsewhere);
    EXPECT_FALSE(only_entry(L"\"").is_elsewhere);
    EXPECT_TRUE(only_entry(LR"(\\?\GLOBALROOT\Device\HarddiskVolume1\a.exe)").is_elsewhere);
    EXPECT_FALSE(only_entry(LR"(\\?\)" + command_).is_elsewhere);
    EXPECT_FALSE(only_entry(command_).is_elsewhere);
    EXPECT_FALSE(only_entry(LR"(robocopy.exe C:\files \\server\backup)").is_elsewhere);
}

// Most of these are left from programs that are gone. But if ICE has misunderstood a command, it
// has to say so.
TEST_F(Startup, SaysWhichFilesAreLost)
{
    const std::wstring key = LR"(Software\Microsoft\Windows\CurrentVersion\Run)";
    const auto is_lost = [&](const std::wstring& command) {
        set(user_, key, L"App", command);
        return read_places().entries.at(0).names_a_lost_file;
    };
    EXPECT_TRUE(is_lost(LR"(C:\Users\me\gone.exe -x)"));
    EXPECT_TRUE(is_lost(LR"("%AppData%\gone.exe")"));
    EXPECT_FALSE(is_lost(LR"(C:\Program Files\App\gone.exe)"));
    EXPECT_FALSE(is_lost(LR"("%ProgramFiles%\App\gone.exe" -x)"));
    EXPECT_FALSE(is_lost(LR"(%windir%\system32\gone.exe)"));
    EXPECT_FALSE(is_lost(L"not used"));
    EXPECT_FALSE(is_lost(command_));
}

// PowerShell under another name is still PowerShell, and its signature is genuine.
TEST_F(Startup, KnowsWhatWindowsKeeps)
{
    EXPECT_FALSE(ice::platform::is_kept_by_windows(program_));
    const std::filesystem::path library = FileFinder().expand(LR"(%windir%\System32\kernel32.dll)");
    if (on_wine()) {
        GTEST_SKIP() << "with Wine, everything belongs to the user";
    }
    EXPECT_TRUE(ice::platform::is_kept_by_windows(library));
}

TEST_F(Startup, KnowsTheNamesOfWindows)
{
    EXPECT_EQ(ice::platform::fake_name_of(write(L"SVCHOST.EXE", "")),
              "SVCHOST.EXE is the name of a part of Windows, but this file is somewhere else");
    EXPECT_EQ(ice::platform::fake_name_of(program_), "");
    const auto is_fake = [](const wchar_t* path) {
        return !ice::platform::fake_name_of(FileFinder().expand(path)).empty();
    };
    EXPECT_FALSE(is_fake(LR"(%windir%\SysWOW64\svchost.exe)"));
    EXPECT_FALSE(is_fake(LR"(%windir%\system32\wbem\WmiPrvSE.exe)"));
    EXPECT_FALSE(is_fake(LR"(%windir%\explorer.exe)"));
    EXPECT_TRUE(is_fake(LR"(%windir%\svchost.exe)"));
    EXPECT_TRUE(is_fake(LR"(%windir%\System32\explorer\explorer.exe)"));
    EXPECT_TRUE(is_fake(LR"(%windir%\Temp\svchost.exe)"));
}

TEST_F(Startup, FollowsShortcuts)
{
    const std::filesystem::path shortcut = write(L"a.lnk", "");
    const auto followed = [&](const ice::ShortcutInfo& info) {
        StartupEntry entry{.command = "a.lnk", .files = {shortcut}, .is_from_others = true};
        ice::platform::follow(info, entry);
        EXPECT_EQ(entry.files.front(), shortcut);
        return entry;
    };
    const std::string path = ice::platform::to_display(program_);
    const StartupEntry program = followed({.targets = {path, path}, .arguments = "-x"});
    EXPECT_EQ(program.files, (std::vector{shortcut, program_}));
    EXPECT_EQ(program.command, "a.lnk [\"" + path + "\" -x]");
    EXPECT_FALSE(program.is_only_a_command);

    EXPECT_EQ(followed({.targets = {"cmd.exe"}, .arguments = "/c " + path}).files.back(), program_);
    EXPECT_TRUE(followed({.targets = {"cmd.exe"}, .arguments = "/c exit"}).is_only_a_command);
    EXPECT_TRUE(followed({.targets = {R"(\\server\share\a.exe)"}}).is_elsewhere);

    // This one could be for a part of the Control Panel.
    EXPECT_EQ(followed({}).command, "a.lnk");
}

// Windows has hundreds of programs, and nobody knows everything that they can do for an attacker.
TEST_F(Startup, ShowsWhatPartsOfWindowsDoForOthers)
{
    const std::wstring key = LR"(Microsoft\Windows\CurrentVersion\Run)";
    set(user_, L"Software\\" + key, L"App", L"winver.exe -x");
    set(user_, L"Software\\" + key, L"Without", L"winver.exe");
    set(machine_, L"Software\\" + key, L"App", L"winver.exe -x");
    set(machine_, LR"(Software\Microsoft\Windows NT\CurrentVersion\Winlogon)", L"VmApplet",
        L"winver.exe -x");
    set(machine_, LR"(Software\Microsoft\Active Setup\Installed Components\Windows)", L"StubPath",
        L"winver.exe -x");
    set(machine_, LR"(Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\App)",
        L"MonitorProcess", L"winver.exe -x");
    set(user_, LR"(Software\Classes\scrfile\shell\open\command)", L"", L"winver.exe -x");
    const StartupList list = read_places();
    EXPECT_EQ(list.entries.size(), 7U);
    for (const StartupEntry& entry : list.entries) {
        EXPECT_EQ(entry.files.size(), 1U);
        EXPECT_EQ(entry.is_only_a_command, entry.name == "App" || entry.name == "scrfile")
            << entry.place;
    }
}

// Libraries for the sign-in window, and others that only have the number of a class.
TEST_F(Startup, LooksUpClasses)
{
    set(machine_,
        LR"(Software\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{1})",
        L"", L"not important");
    set(user_, LR"(Software\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad)", L"App",
        L"{2}");
    set(machine_, LR"(Software\Classes\CLSID\{1})", L"", L"A sign-in with a card");
    set(machine_, LR"(Software\Classes\CLSID\{1}\InprocServer32)", L"", command_);
    set(user_, LR"(Software\Classes\CLSID\{2}\InprocServer32)", L"", command_);
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 2U);
    EXPECT_EQ(list.entries[0].name, "A sign-in with a card");
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
    EXPECT_EQ(list.entries[1].name, "{2}");
    EXPECT_EQ(list.entries[1].files, std::vector{program_});
}

// Every antivirus that wants to see scripts is here, and everything that only says so. PowerShell
// and other programs load its library.
TEST_F(Startup, FindsWhoGetsToSeeScripts)
{
    const std::filesystem::path other = write(L"other.dll", "MZ").native().substr(4);
    set(machine_, LR"(Software\Microsoft\AMSI\Providers\{1})", L"", L"");
    set(machine_, LR"(Software\WOW6432Node\Microsoft\AMSI\Providers\{1})", L"", L"");
    set(machine_, LR"(Software\Classes\CLSID\{1}\InprocServer32)", L"", command_);
    set(machine_, LR"(Software\WOW6432Node\Classes\CLSID\{1}\InprocServer32)", L"", other);
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 2U);
    EXPECT_EQ(list.entries[0].when, StartsWith::program);
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
    EXPECT_EQ(list.entries[1].files, std::vector{ice::platform::to_long_path(other)});
}

// Windows gives these the password at every sign-in.
TEST_F(Startup, FindsNetworkProviders)
{
    set(machine_, LR"(System\CurrentControlSet\Control\NetworkProvider\Order)", L"ProviderOrder",
        L"RDPNP,card");
    set(machine_, LR"(System\CurrentControlSet\Services\card\NetworkProvider)", L"ProviderPath",
        command_);
    set(machine_, LR"(System\CurrentControlSet\Services\other\NetworkProvider)", L"ProviderPath",
        command_);
    const StartupList list = read_places();
    ASSERT_EQ(list.entries.size(), 1U);
    EXPECT_EQ(list.entries[0].name, "card");
    EXPECT_EQ(list.entries[0].files, std::vector{program_});
}

// Every PC is different, but all of them start something.
TEST(StartupOfThisPc, IsNotEmpty)
{
    const StartupList list = ice::platform::find_startup_entries();
    EXPECT_GT(list.entries.size(), 10U);
    for (const StartupEntry& entry : list.entries) {
        EXPECT_FALSE(entry.name.empty());
        EXPECT_FALSE(entry.place.empty());
    }
    EXPECT_TRUE(std::ranges::any_of(list.entries, [](const StartupEntry& entry) {
        return entry.when == StartsWith::driver && !entry.files.empty();
    }));
}

} // namespace
