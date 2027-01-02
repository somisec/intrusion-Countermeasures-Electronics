# Scripts before they run

Many attacks don't bring a program. They use PowerShell, which is on every PC, and give it a script that never touches the disk. So there is no file that a scan could find. But before Windows runs a script, it asks the antivirus. This lets it ask ICE as well:

```powershell
.\ice.exe start
.\ice.exe scripts on
```

The first command lets ICE run in the background. The second one tells Windows about ICE. That changes something for the whole PC, so Windows asks for your permission. A program that is already open, such as another PowerShell window, only asks ICE after you start it again.

| If ICE thinks that a script is | this happens |
| --- | --- |
| clean | Nothing. It runs a few milliseconds later |
| suspicious | It runs, and you get a message. A yellow dot on the ice cube means the same |
| malicious | It doesn't run, and you get a message. Click on it to see why, or to allow the script |

`.\ice.exe scripts` shows whether it's on, and [this](#turn-it-off) turns it off.

## Try it

Microsoft has a harmless text that every antivirus reports on purpose. Open a new PowerShell window for this. The text is in two pieces here, because Defender knows it as well and may be faster than ICE:

```powershell
'AMSI Test Sam' + 'ple: 7e72c3ce-861b-4339-8740-0ac1484c1386'
```

```text
This script contains malicious content and has been blocked by your antivirus software.
```

A few seconds later, there is a message from ICE.

## How it works

```mermaid
flowchart LR
    program["PowerShell wants<br>to run a script"] --> windows["Windows asks every<br>antivirus (AMSI)"]
    windows --> dll["ice-amsi.dll<br>passes it on"]
    dll --> watch["ICE in the<br>background"]
    watch --> worker["ice-worker.exe looks at it,<br>in a sandbox"]
    worker --> watch
    watch --> answer["Go on, or block it"]
```

The part of Windows for this is the [Antimalware Scan Interface](https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps), AMSI. An antivirus registers a small library, and Windows loads that into every program that runs scripts.

| Choice | Reason |
| --- | --- |
| The library does nothing but pass the script on | It's inside of other programs, such as PowerShell or Word. A mistake in there would break them, and a hostile script could attack it. So it never looks at the script, and has no rules in it |
| A worker of its own, in the [sandbox](sandbox.md) | Somebody waits for the answer. So a script doesn't have to queue behind a huge file, and a file that breaks the worker doesn't help a script |
| If ICE doesn't answer, the script runs | An antivirus must never lock up the PC. Without ICE, there is no wait at all. If ICE doesn't answer, the first script waits for five seconds. After that, this program doesn't ask ICE for a minute |
| The library is in `C:\Program Files\ICE antivirus` | Only an administrator can change something there. Anywhere else, malware could put its own library in its place, and would get into every PowerShell |
| Every user has an ICE of their own | The library checks who is at the other end before it says anything |
| ICE remembers clean scripts while it runs | PowerShell reads the same modules every time it starts |

## What ICE gets to see

| Program | What it hands over |
| --- | --- |
| PowerShell | Every script, every command that somebody types, and every text that a script runs. So if a script unpacks another one, ICE sees that one as well |
| JavaScript and Visual Basic, in `wscript.exe` and `cscript.exe` | Not the script, but a list of what it has done so far, such as `IWshShell3.Run("powershell ...")`. They ask before they start something, save a file or connect to the internet |
| Macros in Office | The same kind of list. Nobody has tested this with ICE yet |
| .NET | Whole programs that are only in memory |

Programs with 32 bits have a library of their own. Batch files don't ask anybody, and neither do Python and Node.js.

### Words in pieces

Attackers cut words apart, so that no rule finds them. All of these give `Hello` in PowerShell:

```powershell
'Hel' + 'lo'
"{1}{0}" -f 'lo', 'Hel'
[char]72 + 'ello'
-join [char[]](72, 101, 108, 108, 111)
'Hexxo'.Replace('x', 'l')
```

ICE puts these together before the rules look at the script, and it also reads texts in Base64. It doesn't run anything for that. Everything else, such as a variable, is the end of it.

## What ICE blocks

A rule may only block a script if there is no harmless reason for it. Everything else is suspicious at most.

| The script | ICE says |
| --- | --- |
| Ends the questions to the antivirus, or the event log of PowerShell | malicious |
| Puts machine code into the memory and runs it | malicious |
| Gets the rights of an administrator without asking you | malicious |
| Reads the passwords of Windows from its memory, or sends saved passwords to somebody | malicious |
| Writes down every key that you press | malicious |
| Lets somebody else control the PC | malicious |
| Is one of the well-known tools for attacks, such as Invoke-Mimikatz | malicious |
| Deletes the backups of Windows and turns off its repair, like ransomware | malicious |
| Only deletes the backups of Windows | suspicious |
| Decrypts the passwords that the browser has saved. Some password managers do that as well | suspicious |
| Turns off a part of Defender | suspicious |
| Brings a program to the PC and starts it | suspicious |
| Has a hidden command for PowerShell in it | suspicious |

The first one matters most. Many attacks start with a little script that blinds the antivirus, and nobody sees what comes after it.

Downloading a script and running it right away isn't on the list. Many harmless programs get installed like that. ICE looks at the script that comes back.

The rules are in [`rules`](../rules/README.md), and everybody can add one.

## When ICE is wrong

Click on the message, and then on **Allow it**. ICE won't block exactly this script anymore. If it comes from a file, this does the same, and it also works before the script runs for the first time:

```powershell
.\ice.exe trust C:\Users\me\my-script.ps1
```

After every change, ICE checks it again. Everything that it has found is in `%LOCALAPPDATA%\ICE\findings.txt`.

## Numbers

These are from GitHub's Windows Server 2025, with Windows PowerShell 5.1 and PowerShell 7:

| | Without ICE | With ICE |
| --- | --- | --- |
| Start PowerShell | 0.17 and 0.25 seconds | The same |
| The same after half a minute without a script | 0.17 seconds | 0.25 seconds, because the worker has to start again |
| Load Pester, a module with 1.5 MB of scripts | 1.51 and 0.82 seconds | 1.54 and 0.85 seconds |
| A new script, if it's a small one | | Half a millisecond more |
| Memory for ICE in the background | | 3 to 6 MB, and 15 MB for the worker while there are scripts |

- **Harmless scripts.** ICE looked at 142,100 files: all scripts from the 3,981 most popular packages in the [PowerShell Gallery](https://www.powershellgallery.com/), and from 87 projects on GitHub, most of them for administrators. It would have blocked six scripts, and no harmless one: a keylogger, a tool for attacks on databases, and four that imitate an attack on purpose. Another 17 are suspicious. 13 of those turn off a part of Defender, two delete the backups of Windows, one makes a hidden command, and one is a password manager that reads the passwords of a browser.
- **Harmless files.** The new rules also look at files in a scan. Among the 1.2 million files on GitHub's PC, they report two texts, and both of them turn off Defender.
- **Words in pieces.** PowerShell and ICE had to solve the same 20,000 puzzles, made at random, and always came to the same answer.
- **Attacks.** [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) is a collection of small, harmless tests that do what real attackers do. 758 of them are for PowerShell. ICE only looked at their text, without running them. These are the ones that fit to what ICE looks for, if they have everything in their own text:

| What the tests do | ICE reports |
| --- | --- |
| Switch off the questions to the antivirus (T1685) | 4 of 4 |
| Get all rights without asking the user (T1548.002) | 6 of 8. The other two change a setting that only an administrator can change |
| Copy the memory with the passwords of Windows (T1003.001) | 3 of 3 |
| Delete the backups of Windows (T1490) | 2 of 3. The third one only gives them less space |
| Turn off Defender, or a part of it (T1685) | 5 of 11. The others make a hole that a harmless script can want as well, such as leaving out a folder |

Another 315 of the 758 start with a download or need a file from somewhere else, and ICE would only see that when they run. Most of the others do what every administrator does, such as listing the users of a PC. A rule against that would be wrong all day, so ICE says nothing. That's a job for the next parts of stage 4, which look at what programs do.

## Attacks

Every row is an automated test, except for the last two.

| Attack | What happens |
| --- | --- |
| Cut the evil words into pieces, give them another order, or hide them in Base64 | ICE puts them together and blocks the script |
| Put a zero or three million letters in front of them | ICE reads all of it |
| Make a puzzle that never ends, or one with a gigantic answer | ICE stops at some point, and the rules look at what it has until then |
| Break the worker with a script | The script is suspicious. It runs, and ICE tells the user |
| Stop ICE in the middle of its work | The first script waits for five seconds, and the next ones don't wait at all |
| Connect to ICE and say nothing, or nonsense | The other programs still get their answers |
| Wait for the scripts of PowerShell in the place of ICE, as another user or from a sandbox | The library in PowerShell doesn't say anything |
| End ICE, or wait for the scripts in its place as the same user | **The attack works.** Every program that runs as you may do that, until a service protects ICE |
| Switch off the questions in the memory of a program, without a script | **The attack works.** ICE only sees what the program hands over |

## What went wrong on the way

- **Brackets could have stopped ICE.** The first version that puts words together needed twice as long for each bracket more in a text like `((((((((`. Now there is a limit for the work with a script, and a fuzzer tries to get past it.
- **Harmless scripts use the same words.** A tool from Microsoft that checks Exchange servers reads the list of antivirus programs, and others name attacks in a comment. So a rule needs to know the difference between a name and a command, and only real scripts can show whether it does.
- **Firefox looked suspicious.** It can take over passwords from Chrome, and it keeps all of its code in one large file. The virtual disk that comes with WSL has thousands of files in it. Both had every sign of a script that steals passwords, only in different places. Now signs that only count together don't count in files over 10 MB.
- **ICE locked itself out.** Now and then, a blocked script was missing in the list of findings. While ICE checks the signature of a file, nobody may change it, and because of all the scripts in there, ICE also checked its own list. The same could have happened to an editor that saves a write-up about hacking at that moment. Now ICE leaves a text alone while somebody works on it, and if it can't write to its list, it tries again.

## What it misses

- **Scripts of others.** ICE answers questions about your own scripts, also in a window that you have opened as administrator. It doesn't see those of other users and of Windows itself. That needs a service, and it comes later.
- **The time before ICE runs.** It starts when you sign in.
- **New tricks.** Rules know what attacks looked like until now. Somebody who writes a new script can test it against ICE first, because everybody can read the rules.
- **Tricks without a script.** A program can switch the questions off in its own memory. ICE only notices that if a script does it.
- **A program that already runs as you.** It can stop ICE, or answer the questions in its place.
- **A script that keeps ICE busy.** After five seconds without an answer, it runs. ICE still tells you that it's suspicious.
- **Some PCs.** Windows can be set to ask only an antivirus with a signature, and ICE doesn't have one yet. `.\ice.exe scripts` says so. It also doesn't work with an ARM processor and with Smart App Control.
- **Protected programs.** Some parts of Windows only load libraries from Microsoft. Windows may write that into its event log, with the numbers 3033 and 5038. It does no harm.

## Turn it off

```powershell
.\ice.exe scripts off
```

Do this before you delete ICE. Otherwise, the library stays on the PC. It does nothing without ICE, but it's still in every PowerShell. If a program uses it at that moment, Windows deletes it with the next restart.
