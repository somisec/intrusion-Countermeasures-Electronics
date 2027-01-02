# What starts with Windows

Most malware wants to survive a restart. So it writes itself into a place where Windows looks for programs to start. There are dozens of such places, and hardly anybody ever looks at them. This shows what is in there, and checks the files behind it:

```powershell
.\ice.exe startup
```

```text
When you sign in:
  Discord                           Discord Inc.                      C:\Users\me\AppData\Local\Discord\Update.exe
  my backup                         (not signed)                      C:\Users\me\backup.ps1

Together with Windows:
  Steam Client Service              Valve Corp.                       C:\Program Files (x86)\Common Files\Steam\steamservice.exe

At certain times, or when something happens:
  Firefox Default Browser Agent...  Mozilla Corporation               C:\Program Files\Mozilla Firefox\default-browser-agent.exe

Checked 1,088 entries and 861 files behind them in 9.7 seconds.
The list leaves out 946 that belong to Windows, 2 drivers with a genuine signature, 106 that are turned off and 15 without a file behind them. Add --show-all to see everything.
Found nothing suspicious.
```

Windows itself starts about a thousand things. So the list only has what doesn't belong to Windows: what it is, who has signed it, and where the file is. In the middle, it can also say:

| | Meaning |
| --- | --- |
| `(not signed)` | Nobody has signed this file. That's normal for your own scripts and for many free programs |
| `(wrong signature)` | Somebody has changed the file after it was signed |
| `(doubtful signature)` | There is a signature, but Windows doesn't trust it. Anybody can make one like that |
| `(only a command)` | A part of Windows does whatever the command says, and there is no other file that ICE could check. So read the command |
| `(not checked)` | The file is on another computer. ICE never gets a file from there, because then an attacker would know that somebody is looking |
| `(nothing there)` | The file is gone. Most likely, somebody has deleted a program and left the entry behind. If it was in one of the folders for programs, ICE only counts it, because only an administrator could put a new file there |

Some scheduled tasks are only visible for administrators. For the whole list, open PowerShell as administrator.

ICE never changes anything here. [Below](#turn-something-off) is how you can turn something off.

## Where ICE looks

| When it starts | Places |
| --- | --- |
| When somebody signs in | The `Run` and `RunOnce` keys of the registry, also those for old programs and for group policies. The startup folders. Winlogon, Active Setup, logon scripts, libraries for the sign-in and for Explorer. Scheduled tasks that wait for a sign-in |
| Together with Windows | Services and drivers, programs that run before there is a desktop, and libraries for passwords, printers and the time. Scheduled tasks that wait for the start of Windows |
| At certain times, or when something happens | All other scheduled tasks, the screen saver, [WMI](https://learn.microsoft.com/en-us/windows/win32/wmisdk/receiving-a-wmi-event), programs that help people to read or type, and what Windows starts if a service or a program breaks |
| Together with other programs | Programs that take the place of another one, commands for every `cmd.exe`, profiles of PowerShell, and libraries that end up inside of other programs, such as AppInit, add-ins for Remote Desktop, everything that gets to see [scripts before they run](scripts.md), and classes of a user that take the place of one from Windows |

It reads the settings of the PC, and of every user who is signed in. The list of places comes from [Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns), and from the tests of [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), which does what real attackers do. [Some places](#what-it-misses) are still missing.

## What happens to an entry

```mermaid
flowchart LR
    entry["What does Windows<br>start here?"] --> files["Which files<br>are behind it?"]
    entry --> command["Is there something<br>strange in the command?"]
    files --> scan["Check them,<br>like in a scan"]
    scan --> shortcut["If it's a shortcut,<br>where does it lead?"]
    shortcut --> files
```

Most entries are only a text, such as `rundll32.exe C:\a b\c.dll,Run`. ICE has to find out which files that means. Windows has some surprising rules for it:

- Without quotes, `C:\Program Files\App\app.exe` also starts `C:\Program.exe`, if somebody has put a program there. So ICE tries every blank, in the same order as Windows.
- A name without a folder can be in many places. ICE looks there in the same order as well.
- If a part of Windows runs a script or a library, that's the file to check. Everybody can let `powershell.exe` run anything, and its own signature is always fine.
- A copy of `powershell.exe` with the name `updater.exe` also has the genuine signature of Windows. So a file only belongs to Windows if it's in one of its folders, and if Windows itself or an administrator has put it there. Some of these folders are open for everybody, such as `C:\Windows\Temp`.

## Commands

Attackers like to do without a file, because then an antivirus has nothing to check. They write everything into the command, and let a part of Windows run it. So ICE also looks at the commands. The same rules look at them as in a scan, and there are some signs that harmless commands hardly ever have:

| Sign | Meaning |
| --- | --- |
| `hidden_command` | It's scrambled, so that nobody sees what it does. ICE shows the real command, if it's only Base64 |
| `download_and_run` | It gets something from the internet and runs it right away |
| `script_in_command` | There is a whole script in it |
| `command_in_registry` | It gets its real command from the registry |
| `disguised_script` | It runs a script that looks like a picture or a library |
| `hidden_file` | It runs something that is hidden behind another file. Windows can do that, and Explorer doesn't show it |
| `hidden_end` | There are so many blanks in it that nobody sees its end |

And some signs are about the entry itself:

| Sign | Meaning |
| --- | --- |
| `lock_screen` | It takes the place of a program that everybody can start before signing in, such as the one for sticky keys. That's an old way around the password |
| `hidden_task` | Somebody has hidden a scheduled task, so Windows runs it but doesn't show it anywhere |
| `hidden_name` | There is a character in its name that the registry editor can't show |
| `every_program` | It starts first, whenever somebody opens a program. Mostly, it starts that one as well, so nobody notices |
| `stolen_rights` | A part of Windows with the rights of an administrator starts it, and Windows doesn't ask the user |
| `fake_windows_folder` | It tells the programs of a user that the folder of Windows is somewhere else |

A file with a name such as `svchost.exe` is also suspicious if it isn't in the folder where Windows has it.

## Shortcuts

A shortcut is a command in a file, so ICE looks at it in the same way. That also happens in every normal scan, in the background and inside ZIP files, because criminals send shortcuts by e-mail.

- A shortcut says up to four times what it opens, each time in another way. Normally, they agree. ICE looks at all of them, because Windows only shows one.
- Windows never shows the ending `.lnk`. So `invoice.pdf.lnk` looks like a document. If it runs a command, ICE calls it suspicious.
- A normal shortcut has about 2 KB. Some attackers hide a whole program behind its end. From 4 KB on, ICE calls that suspicious too.

`ice inspect` shows what a shortcut opens.

## Numbers

GitHub has a new PC for every test, and these are from two of them:

| | Windows 11 | Windows Server 2025 |
| --- | --- | --- |
| Entries | 1,088 | 1,111 |
| Files behind them | 861 | 909 |
| Entries without the rights of an administrator | 1,016 | 1,059 |
| Time | 10 seconds | 36 seconds, and 3 if Windows still has the files in memory |
| Suspicious | Nothing | Nothing |

- **Popular programs.** On five more PCs with 74 programs, from Discord, Steam and NordVPN to OneDrive and Malwarebytes, ICE lists what they start and calls nothing suspicious.
- **38 harmless programs and scripts** in all kinds of places, from the `Run` key to WMI, and seven entries with one of the signs from above. ICE finds all of them. [A script](../tests/check-startup.ps1) repeats this with every change.
- **Autoruns** from Microsoft shows the same services, drivers, scheduled tasks and Run keys, and the places that [ICE doesn't know yet](#what-it-misses).
- **Shortcuts.** Every one of these PCs has about 300 of them, and ICE and Windows always agree about what they open.
- **Harmless commands.** Among 3,900 different lines from the registry and the scheduled tasks of both PCs, none has a sign.

## What it misses

- **Some places.** ICE doesn't look at add-ins for Explorer, Office, browsers and Python, at codecs, at libraries for the network, at the databases with fixes for old programs, and at downloads in the background (BITS). Autoruns knows more places than any other program.
- **Apps from the Microsoft Store.** They have their own list, and it's in the settings of Windows under **Apps > Startup**.
- **Users who aren't signed in.** Windows only loads the settings of the others.
- **A harmless program that loads a bad library.** Many programs look for libraries in their own folder first. If somebody puts one there, the program is still genuine. ICE only finds it if it scans the folder.
- **A genuine program in the wrong place.** With all rights, somebody can copy `cmd.exe` over the program for sticky keys. Both are genuine parts of Windows.
- **Malware that is already stronger than ICE.** With administrator rights, it can change what Windows tells ICE.
- **New tricks.** ICE knows the common signs of a bad command. An attacker can still write one that looks harmless.
- **Commands that you know.** You can [trust a file](../README.md#when-a-list-or-a-rule-is-wrong), but not a command yet. So ICE warns about it every time.
- **New entries.** This is a look at one moment. ICE doesn't notice in the background yet when a program adds itself.

## Turn something off

First, find out what it is. `.\ice.exe inspect <file>` shows who has signed a file, and a search for its name often helps. If you don't need it, this shows where it is:

```powershell
.\ice.exe startup --show-places
```

| Where it is | How to turn it off |
| --- | --- |
| A `Run` key, or the startup folder | Press Ctrl+Shift+Esc and choose **Startup apps** |
| A service | Press Windows+R, type `services.msc`, open the service and choose **Disabled** |
| A scheduled task | Press Windows+R, type `taskschd.msc` and disable it |
| Another place in the registry | Press Windows+R and type `regedit`. Before you delete something there, save the key with **File > Export** |
| WMI | In PowerShell as administrator, with the name from the list: `Get-CimInstance -Namespace root/subscription __EventConsumer \| Where-Object Name -eq 'the name' \| Remove-CimInstance` |

If ICE has found malware, turning off the entry isn't enough. Disconnect the PC from the internet, and [scan all of it](../README.md#use-it).
