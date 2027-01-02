# In the background

`ice start` lets ICE check every new or changed file from now on. This page explains how that works, what it needs, how it was attacked and what it misses. The same program can also look at [scripts before they run](scripts.md).

## How it works

```mermaid
flowchart LR
    windows["Windows reports<br>what changed"] --> collect["One thread for each<br>folder collects it"]
    collect --> quiet["Wait until a file is<br>quiet for a second"]
    quiet --> scan["One thread lets the worker<br>look into the files"]
    scan --> news["Leave out what the user<br>trusts or knows already"]
    news --> user["Message, coloured dot<br>and findings.txt"]
```

| Choice | Reason |
| --- | --- |
| `ReadDirectoryChangesW` | It works without a driver and without special rights. A driver could stop a file before somebody opens it, but Windows only loads one with a signature from Microsoft. That comes in stage 5 |
| Wait for a quiet second | A download changes its file hundreds of times, and one check at the end is enough. A file that is never quiet gets checked after a minute anyway |
| Longer and longer pauses | The database of a browser changes all day. ICE checks the same file again after 5 seconds, then after 10, and so on up to 10 minutes |
| A normal priority for the thread that scans | The first version had a low one. While other programs kept the processor busy, it sometimes took more than three minutes to find a new file. Malware could do that on purpose |
| Its own program, `ice-watch.exe` | It has no console window. It runs with the rights of the user, and `ice start` refuses to run as administrator |
| `ice-worker.exe` looks into the files | It does that in a [sandbox](sandbox.md), because nobody can trust what is in them. If a file breaks it, ICE reports the file and starts a new worker. Scripts have a worker of their own, because somebody waits for those |
| Large files have to wait | ICE checks a file over 64 MB in small steps, so the others don't have to wait for it. And it only starts when nobody writes to the file anymore. Reading a huge download again and again while it grows would be a waste |
| The same for what is in an archive | If more than 64 MB come out of it, that's one of the large files |
| It leaves a text alone while somebody writes it | For a few milliseconds, nobody may change a file while ICE checks its signature. If an editor wants to save a write-up about hacking right then, it gets an error. So ICE does without the signature there, because a text can't do any harm |
| Nothing over 4 GB | Windows can't start a program that is larger. A virtual disk changes all the time, and reading all of it takes minutes |

ICE writes everything it finds to `%LOCALAPPDATA%\ICE\findings.txt`. That includes the first words of a script, so ICE doesn't warn about this file itself. For two kinds of files, that's the only place where it mentions them:

- **Another antivirus already blocks the file,** such as Defender. It shows its own message, and a second one wouldn't help.
- **It's only a text with commands from attacks,** such as a write-up about hacking. It [can't run by itself](../README.md#rules), and nobody wants a message every time when they save it.

The options for the background and the entry that starts ICE with Windows are in the registry of the current user, and `ice stop` removes both.

## When too much happens at once

Windows remembers the changes in a folder until ICE asks for them, but only up to 64 KB. If somebody unpacks a huge archive, Windows can lose all of them, and only says that something is missing.

ICE then looks through the whole folder for files that changed in the meantime. It can't rely on the date that everybody sees, because many programs give an unpacked file its old date. So it uses the time of the last change that Windows keeps for itself. That one also moves on when a file or a folder only gets a new name or a new place.

Such a search takes breaks that are as long as the work, so other programs get their turn. ICE does the same with large files.

## What it needs

| On GitHub's Windows machine, with a list of a million hashes | |
| --- | --- |
| Memory while nothing happens | 17 MB. The list is 12 MB of that |
| Memory of the worker while it checks files | 6 MB, or 18 MB after a program has turned up, because it then needs the rules for malware families |
| Memory for a single file | Up to 64 MB more, for less than a second. A file over 64 MB needs less, because it comes in pieces |
| Processor time while nothing happens | Less than 0.1% of one core |
| Time until it finds a new file | 1.3 to 1.4 seconds, also next to Defender |
| The same while other programs keep the processor busy | 1.6 seconds, or 1.8 next to Defender |

Thirty seconds after the last check, the worker ends, and all of its memory is free again. Some programs write to their files all day, for example browsers. Then the worker keeps running. When other programs need memory, Windows takes it from ICE first.

To see what ICE does all day, use `ice watch --show-all`. It does the same in a console window and shows every check.

## Attacks

Every row is an automated test, except for the last two. [The sandbox](sandbox.md) has more of them.

| Attack | What happens |
| --- | --- |
| Hide one bad file among 10,000 new ones | ICE finds it |
| Change so much that Windows loses the changes | ICE notices that and looks for the changed files itself |
| Move a whole folder with malware here | Windows only reports the folder, so ICE looks what is in it |
| Keep every processor core busy | ICE still finds a new file after two seconds |
| Lock a file until ICE gives up | It never does. It tries again after a pause of 10 minutes at most |
| Make a file huge, so that ICE gives up on it | ICE checks all of it, up to 4 GB |
| Keep ICE busy with huge files | The small ones don't have to wait for them |
| Write to a file faster than ICE can read it | ICE stops after 64 MB and goes on with the other files. It comes back when nobody writes to this one anymore |
| Fill the memory with thousands of extremely long file names | ICE only remembers about 8 MB of them, and looks for the rest later |
| Make an empty file, wait for the check, and fill it through a memory mapping | **The attack works.** Windows doesn't report a change like that. A scan of the folder finds the file |
| Stop ICE, or change its options in the registry | **The attack works.** Every program that runs as the same user may do that, until a service protects ICE |

## What it misses

- **The first second.** Another program can open a new file before ICE has checked it.
- **Files that were there before.** ICE only looks at changes. A scan checks everything.
- **Changes while ICE isn't running,** for example before you sign in.
- **Files over 4 GB,** and files that exist only in the cloud. ICE should notice when Windows downloads one of those, but nobody has tested that with OneDrive yet.
- **Some lost changes.** If somebody fakes the time of the last change, the search after lost changes doesn't find the file. USB sticks don't have that time at all, so ICE has to rely on the normal date there.

ICE keeps the folders that it watches open. Windows can't eject a USB stick in the meantime, so use `ice stop` first.
