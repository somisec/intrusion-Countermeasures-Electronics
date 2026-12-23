# Stage 1: find known malware and lock it up

ICE 0.1 compares every file in a folder with a list of known malware and moves what it finds to quarantine. This page explains how that works, how it was attacked and what it misses.

## How a scan works

```mermaid
flowchart LR
    walk["One thread walks<br>through the folders"] --> queue["Queue with at<br>most 256 files"]
    queue --> hash["The other threads read<br>and hash the files"]
    hash --> look["Look up each hash<br>on the lists"]
    look --> report["Report, one<br>file at a time"]
```

| Choice | Reason |
| --- | --- |
| SHA-256 from Windows itself | Home-made cryptography is easy to get wrong. The tests check it against the official NIST examples |
| A queue with a limit | Files are found faster than they are read. Without a limit, the queue would grow with the size of the disk |
| One thread for each logical processor | More threads didn't make it faster. See [speed](speed.md) |
| A sorted array for the hashes | A million hashes take 12 MB, because ICE only keeps the first 12 of 32 bytes. A `std::unordered_set` needs more than twice as much. It finds a hash faster, but reading a file takes far longer than either |
| Its own walk through the folders | `std::filesystem` stops at the first problem and can't tell which files exist only in the cloud |

## How a file gets into quarantine

Another program could swap the file between the scan and the move. ICE would then move the wrong one, for example a file the user needs. This kind of bug is called TOCTOU: time of check to time of use. That is why the move goes in this order:

1. ICE opens the file and keeps it open. Other programs can still read it, but they can't change, rename or replace it.
2. It writes a scrambled copy to the quarantine folder and hashes what it copies. Scrambled contents can't run.
3. If that hash isn't the one from the scan, ICE throws the copy away and leaves the file where it is.
4. It reads the copy back from the disk and checks it.
5. Only then it removes the original, through the same open file as in step 1.

Putting a file back checks the hash too, and never overwrites another file.

## Attacks

Every row is an automated test that runs on Windows after every change.

| Attack | What happens |
| --- | --- |
| Change one byte of the malware | **The attack works.** The hash is different, so ICE doesn't recognise the file |
| Give the malware another name | ICE recognises it. The name doesn't matter |
| After the scan, swap the folder for a link to another folder | The hash doesn't match, so nothing is moved |
| Get a Windows file onto the list | ICE moves nothing out of the Windows folder |
| Damage the file in quarantine | ICE notices and doesn't put it back |
| Make a folder that links to itself | The scan doesn't follow links, so it still ends |
| Plant a fake `wintrust.dll` next to ICE | ICE only loads DLLs from Windows' own folder |
| Change one byte of a file from Windows | The signature doesn't match anymore, so ICE reports the file if it's on a list |
| Use a very long path, or a name that ends in a dot | The scan still finds the file |

## When the list is wrong

The first scan of a whole PC used 92% of MalwareBazaar's list and checked 547,046 files (258 GB) in 6 minutes and 48 seconds. It reported five files. None of them was malware:

| File | What it really is | How that was checked |
| --- | --- | --- |
| `cryptext.dll` | A part of Windows | Microsoft's signature is valid, and [Winbindex](https://winbindex.m417z.com/hashes/cb.html) knows its hash |
| `typosquatting_list.pb` | A data file of Microsoft Edge | [ANY.RUN](https://any.run/malware-trends/emmenhtal/) lists its hash next to the malware Emmenhtal. Most likely, Edge was on the test PC where that malware ran |
| `xz.exe`, `xzcat.exe` and `unxz.exe` | One tool that comes with Git, under three names | It has the same hash as the file in the official release of Git 2.55.0.5 |

That is why ICE now looks at the signature of every file that a list reports. A genuine part of Windows doesn't count. Not every signature from Microsoft is good enough for that: Microsoft also signs drivers from other companies, and attackers have got a signature that way before.

For the rest there is `ice trust`. It remembers the hash of a file and not its name, so malware can't take the place of a trusted file.

Nothing disappears silently. Every scan says how many files it ignored, and `--show-ignored` says which ones and why.

## What went wrong

- **A restored file looked safer than it was.** A browser leaves a note on every downloaded file, and Windows uses it to warn people. The first version of the quarantine lost that note, and an empty `catch` hid the error. Only the tests on real Windows showed it.
- **An empty list looked like good news.** With a list without hashes, for example after a failed download, ICE said "Found no known malware". Now it refuses such a list.
- **ICE would have loaded a planted DLL.** Windows looks for the DLLs of a program in the program's own folder first. Malware in the Downloads folder could have called itself `wintrust.dll` and made every signature look genuine. Now ICE only loads DLLs from Windows' own folder.

## Numbers

| What | Result |
| --- | --- |
| Scan a whole PC with 547,046 files (258 GB), with 16 threads and Microsoft Defender running | 6 minutes and 48 seconds |
| False alarms in that scan | 5 files. ICE can handle all of them now |
| Load a list with a million hashes, on GitHub's slower machines | About 1 s |

More measurements are in [speed](speed.md).

## What it can't do

- Recognise malware that isn't on the list
- Look inside zip files and other archives
- Stop a program before it starts. ICE only scans when somebody asks it to

Stage 2 works on the first point. It looks for patterns inside a file, so changing one byte is no longer enough.
