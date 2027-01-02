# The sandbox

An antivirus reads every file on a PC, also those that somebody has made to attack it. If there is a mistake in the scanner, such a file can take it over, and then it can do everything that the scanner can do. That has happened to big names: to [Symantec and Norton](https://projectzero.google/2016/06/how-to-compromise-enterprise-endpoint.html) in 2016, and to [Defender](https://nvd.nist.gov/vuln/detail/CVE-2017-0290) in 2017. Since 2018, Defender can look into files [in a sandbox](https://learn.microsoft.com/en-us/defender-endpoint/sandbox-mdav).

ICE does the same. Only one of its programs looks into files, `ice-worker.exe`, and Windows keeps that one locked up. From here on, ICE can also read complicated files, such as the inside of a program or an archive.

## How it works

```mermaid
flowchart LR
    ice["ice.exe or ice-watch.exe<br>finds and opens files, decides<br>about them and asks the user"]
    subgraph sandbox ["Sandbox"]
        worker["ice-worker.exe<br>calculates the hash, runs the rules<br>and asks the learned model"]
    end
    ice -- "one open file after another" --> worker
    worker -- "hash, type, rules that match<br>and points" --> ice
```

| Choice | Reason |
| --- | --- |
| ICE opens the files, and only lends them to the worker | So the worker doesn't have to open anything itself. It can read the files that it gets, but it can't change them or find out where they are |
| ICE decides | The worker only says what is in a file. The lists of malware, the files that the user trusts and the quarantine are out of its reach |
| ICE checks every answer | After an attack, there can be anything in it. The code that reads the answers is small, and a fuzzer throws random data at it. A text can't have a second line, so it can't pretend to be a message from ICE |
| All threads share one worker | Every thread has its own pipe to it. The rules for malware families are only in memory once |
| The worker only runs when there is something to do | In the background, it ends after 30 seconds without a new file, and all of its memory is free again. The next file starts a new one |
| [Scripts](scripts.md) have a worker of their own | Somebody waits for those, so they don't have to queue behind a huge file |
| The worker ends together with ICE | So nothing is left running, also if somebody ends ICE in Task Manager |

## What a file can't do anymore

Browsers and apps from the Store use the same locks. Windows puts them on when the worker starts, and nobody can take them off again. Some of them overlap, so one mistake in Windows doesn't open everything.

| A file has taken over the worker, and now it wants to | What stops it |
| --- | --- |
| Read, change, delete or list the files of the user, or make a new one | The app container. Hardly anything on a PC lets it in |
| Read or change the registry | The app container |
| Read the memory of ICE, run code in there, take its open files or end it | The app container |
| Use the network or talk to another program | The app container. Even that would need a special permission, and it has none |
| Change the file that it came from, or find out where that is | ICE only lends it for reading, and the app container hides the place |
| Start another program | Windows doesn't let it, and there is only room for one program |
| Bring its own code, or change the code of the worker | No memory can become code |
| Load a DLL | Only those from Microsoft work, and only from Windows' own folder |
| Show a window, for example to ask for a password | The part of Windows for windows is switched off |
| Attack the file system through its special commands | They are switched off. An older Windows, such as Server 2022, can't do that |
| Fill the memory | At 3 GB, that's it |
| Fill the memory of ICE with endless answers | There is a limit for every answer, and for the number of files that an archive can have |

[tests/sandbox_test.cpp](../tests/sandbox_test.cpp) tries all of this from the inside, with 25 attempts, and every build repeats it. The same test also runs without the sandbox. There, almost all of the attempts work, so they are real ones.

If you want to see the sandbox yourself, start [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) and show the column **Integrity Level** during a scan. It says "AppContainer" for `ice-worker.exe`.

## If a file breaks the worker

ICE notices right away when the worker ends, and after five minutes when it hangs. For a script, it's three seconds. But the threads share the worker, so another file could be to blame. That's why ICE looks into the file once more, with a worker of its own.

If that one breaks too, ICE calls the file suspicious, says why, and goes on with the others. So nobody can hide a file, or stop a scan, by breaking the scanner. If a harmless file breaks the worker as well, something is wrong on the PC, and ICE says that instead.

## What it costs

These are scans on GitHub's Windows machine with 2 logical processors, 26 December 2026. The files were already in memory.

| | Before | With the sandbox |
| --- | --- | --- |
| 6,196 files of Python (179 MB) | 1.6 s | 1.9 s |
| 9,547 files of Git (459 MB) | 5.6 s | 6.0 s |
| 21,557 files of Windows (4.7 GB) | 67 s | 68 s |
| 20 files of 62 to 500 MB (3.1 GB) | 16 s | 16 s |
| Memory for those, with 16 threads | 190 MB | 200 MB in both programs together |

Every file costs about 0.08 milliseconds more, because the two programs have to talk to each other. To start the worker, ICE needs 0.03 seconds.

A Windows 11 PC with 16 logical processors shows what that means for a whole disk. Defender was running as well:

| First scan of drive C: | Before, 26 December 2026 | With the sandbox, 27 December 2026 |
| --- | --- | --- |
| Files | 581,445 (244.5 GB) | 577,005 (242.9 GB) |
| Time | 721 s | 734 s |
| Speed | 339 MB per second | 331 MB per second |

So the sandbox costs about 2%. The next scan read the 916 files that were new or had changed, and took 29 seconds.

While nothing happens in the background, ICE needs less memory than before: 17 MB instead of 21, with a list of a million hashes. `ice-watch.exe` doesn't have any rules in it anymore.

## What it doesn't solve

- **A file that takes over the worker can lie,** about itself and about the files that come after it in the same scan. It could call malware clean. The next scan starts with a new worker, but it leaves out the files that seemed to be clean, unless you add `--all`.
- **A mistake in Windows itself.** The worker still needs Windows to read files, and a mistake in there could open the sandbox. It has far fewer ways to get to one than a normal program.
- **Some files are open to everybody,** such as `C:\Windows\win.ini`. The worker can read those. There is nothing secret in them, and it can't send them anywhere.
- **What still happens outside.** `ice hash`, `ice trust` and the quarantine read files from the first byte to the last, but only to calculate a hash or to make a copy. `ice type` looks at the first bytes. And Windows checks the signature of a file if ICE has found something in it, if the [score](score.md) of a program is close to a warning, or if you use `ice inspect` or `ice startup`. It has to look into the file for that.
- **Commands from the registry.** ICE has to find out which files a command starts, so it takes the text apart outside of the sandbox. The worker only runs the rules on it. That code is small, and it has a [fuzzer](../fuzz/command_fuzzer.cpp) of its own.
- **ICE can't run from another PC.** Windows doesn't start the sandbox from a network folder.
- **PCs with an ARM processor.** Windows runs ICE there by translating its code all the time, and that doesn't work in this sandbox. ICE says so, and only looks into files with `--no-sandbox`.

If Windows can't start the sandbox on your PC, ICE says so and stops. It never goes on without it. You can still scan with `--no-sandbox`, but then a file that attacks ICE can do everything that you can do.

## What went wrong on the way

- **Windows didn't find the app container.** It only starts a program in one that it knows, so there has to be an entry for it. ICE makes a new one for every worker, and removes it as soon as the worker runs. Nothing is left behind.
- **The first version had a console window.** But the console is a program of its own, and the worker isn't allowed to start any. Now ICE tells Windows that the worker doesn't need one.
- **YARA-X normally turns rules into machine code while it runs.** In the sandbox, no memory can become code. Luckily, YARA-X offers another way, and ICE has used that one since stage 2.
- **A thread that waits looked like one that hangs.** Large files share a limited amount of memory, so a thread can wait for minutes. Now ICE only gives up if the worker is silent for all threads.
- **A new worker doesn't know what the last one has read.** In the background, ICE reads a large file in steps. If another file breaks the worker in between, ICE has to start from the beginning again. Otherwise, nobody would ever look at the first steps.
