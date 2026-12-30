# Speed and memory

`ice scan` checks several files at the same time: as many as the processor can handle. On a PC with 16 logical processors, that makes it five times faster once the files are in memory.

## On a Windows 11 PC with 16 logical processors

`C:\Windows\SysWOW64` with 4,695 files (1.3 GB), 22 December 2026. The files were already in memory.

| Threads | Time |
| --- | --- |
| 1 | 2.0 s |
| 4 | 0.6 s |
| 16 | 0.4 s |

The whole disk of the same PC, with 547,046 files (258.2 GB), took 408 seconds. That is 633 MB per second, with a list of 1.2 million hashes and Microsoft Defender running at the same time.

## On GitHub's Windows machines with 2 logical processors

The same folder there has 5,058 files (1.2 GB).

| Threads | From disk | From memory |
| --- | --- | --- |
| 1 | 39.3 s | 1.2 s |
| 2 | 68.0 s | 0.6 s |
| 8 | 26.4 s | 0.8 s |
| 32 | 37.8 s | 0.8 s |

More threads than the processor can run don't help. That's why ICE uses one for each logical processor.

The times from disk say little. Every row ran on another machine, and GitHub's disks differ more than the threads do.

## Next to Defender

Defender checks a file before another program can open it. This is a scan of Git, 9,547 files with 459 MB, on GitHub's machine with 2 logical processors, 24 December 2026. The files were already in memory.

| | Time | Processor time of ICE | Processor time of Defender |
| --- | --- | --- | --- |
| Without Defender | 1.9 s | 3.2 s | None |
| With Defender, first scan | 53.2 s | 4.7 s | 93.0 s |
| Next scan | 0.4 s | 0.7 s | None |

This was before the rules for malware families. With them, the first scan takes about 7 seconds without Defender.

So Defender decides how long the first scan takes. The PC with 16 logical processors shows the same. On 23 December 2026, a scan of the whole disk with 651,808 files (258.9 GB) took 657 seconds. ICE needed 78 MB of memory and up to 10% of the processor, but Defender up to 90%.

Every thread of ICE waits until Defender has checked its file. With fewer threads, such as `--threads 4`, Defender has less to do at the same time, and the PC stays free for other work.

## The next scan

ICE remembers clean files, and doesn't open them again until they change. It only asks Windows for the number of the last change of each file, and for that, Defender has nothing to check. This is what 650,000 small files need on the same machine from GitHub:

| | Time | Processor time of ICE | Processor time of Defender |
| --- | --- | --- | --- |
| First scan | 169.2 s | 206.4 s | None, it was turned off |
| Next scan | 25.3 s | 42.3 s | The same |
| Next scan, next to Defender | 55.1 s | 56.4 s | 1.1 s |

The PC with 16 logical processors shows the same. On 26 December 2026, the first scan read 581,445 files (244.5 GB) in 721 seconds. The next one only read the 1,203 files that were new or had changed, and took 34 seconds.

It doesn't matter how large the files are. For all of them together, the list takes 16.5 MB on the disk, and ICE needs up to 38 MB of memory.

A few files are read every time: those that another program can write to at that moment, and those that changed less than a minute before the scan. In `C:\Windows\System32`, that was 201 of 21,550 files.

ICE has to lock a file for a very short moment to find out whether somebody can write to it. It never does that with a file that has just changed. Without this rule, a program that wrote to its log all the time couldn't open it in 1,911 of 20,000 attempts. With it, that never happened.

## With a full malware list

GitHub's machines need about a second to load a list with a million hashes. After that, looking up a hash costs less than a millionth of a second, so a long list doesn't slow the scan down.

## With rules

Rules cost little, because ICE reads a file only once for its hash and the rules. On the PC above, the first rules made a scan of the whole disk about 10 seconds longer, and the disk had grown in the meantime too.

Since then, YARA-X runs the rules instead of ICE's own engine. On one core of a Linux machine, both got through about 1,400 MB of programs per second.

The rules for malware families need much more time, because there are more than 1,800 of them. One core gets through about 130 MB per second with them, and 830 without. That's why ICE only uses them on programs. Everything else is as fast as before. This is `C:\Windows\System32\drivers` on GitHub's Windows machine, 612 files with 158 MB that were already in memory:

| | Time |
| --- | --- |
| With all rules | 1.9 s |
| With ICE's own engine, which doesn't know the rules for families | 0.3 s |
| Without rules | 0.2 s |

A whole PC shows less of that. The first scan mostly waits for the disk and for Defender, and the next ones only read what has changed.

The rules check files of any size. One file with 1 GB takes a core about a second, or up to three seconds if there are only zeros in it. Files that somebody made to be as slow as possible still get through with 4 MB per second or more. The disks of virtual machines are left out, because the two on the PC above alone have about 100 GB.

## ZIP files

ICE has to unpack an archive before it can look at the files in there. This is what 518 ZIP files need that people download from projects on GitHub, on a Windows machine there with 4 logical processors:

| | Size | Files | Time |
| --- | --- | --- | --- |
| The ZIP files | 10.3 GB | 151,753 in there | 130 s |
| The same files, after somebody has unpacked them | 25.2 GB | 114,683 | 84 s |

The second number of files is smaller, because another 37,041 are in archives that were in there.

If there is nothing new, the next scan doesn't open an archive again, like any other file.

An archive can't fill the memory. When 16 threads look into large ones at the same time, `ice.exe` needs 14 MB and `ice-worker.exe` 122 MB.

## Memory

YARA-X would like to have a whole file in memory. At first, every thread had its own large file, and a scan of the PC above took up to 0.7 GB. Now all threads share 128 MB for files over 4 MB. If that is used up, a thread waits for the others. Files over 64 MB come in pieces of 4 MB, so they don't need more.

| With 16 threads | Before | Now |
| --- | --- | --- |
| 16 files of 62 MB at the same time | 813 MB | 175 MB |
| 76,867 ordinary files | 720 MB | 230 MB |

These numbers come from Linux, where Wine ran ICE. On GitHub's Windows machine, the 16 large files and four more with 500 MB each need 186 MB. All of them start like programs there, so every thread uses the rules for malware families. Those take about 15 MB, and 2 MB more for each thread.

A list with a million hashes takes 12 MB instead of 32. ICE only keeps the first 12 of 32 bytes. The chance that a harmless file has the same start as a hash on the list is still only 1 in 10^22.

In the background, ICE needs about 20 MB. [In the background](background.md) has more about that.

## With the sandbox

Since 26 December 2026, a second program looks into the files, in a sandbox. The other numbers on this page are older. With small files, a scan takes up to 16% longer when all of them are in memory already. With large ones, it makes no difference. [The sandbox](sandbox.md#what-it-costs) has the numbers.

## Measure it on your own PC

The first scan brings the files into memory. Compare the second and the third. Without `--all`, they wouldn't read the files again:

```powershell
.\ice.exe scan C:\Windows\SysWOW64
.\ice.exe scan C:\Windows\SysWOW64 --all --threads 1
.\ice.exe scan C:\Windows\SysWOW64 --all
```

Add `--engine ice` to use ICE's own engine, or `--no-builtin-rules` to scan without rules.
