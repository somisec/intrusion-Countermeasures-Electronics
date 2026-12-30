# What is inside a ZIP file

Malware often comes in a ZIP file. The rules and the hash lists can't recognise it in there, because the archive squeezes it into something else. So ICE unpacks ZIP files and looks at every file in there, as if it were on the disk: its hash, the rules, its name, and the [score](score.md) if it's a program.

New Office documents, Java programs, apps for Android, packages for Python and extensions for browsers are ZIP files as well. ICE looks at the contents and not at the name, so it finds all of them.

`ice inspect` shows what ICE sees:

```text
Inside, there are 3 files:

          Size  Type                                Name
       36.2 KB  ZIP archive or new Office document  more.zip
      146.3 KB  Windows program                     more.zip > invoice.pdf.exe
      24 bytes  unknown                             read me.txt
```

## How it works

| Choice | Reason |
| --- | --- |
| An unpacker of its own | Nearly all ZIP files use DEFLATE, and that takes about 500 lines of code. So one person can check it. ICE also has to know the methods that Explorer knows and most libraries don't, see below |
| It only runs in the [sandbox](sandbox.md) | If there is a mistake in it, a file that uses it can't get anywhere |
| Nothing gets written to the disk | ICE unpacks a file in memory, looks at it and forgets it again |
| It never has more than 1 MB of a large file in memory | Normally, nobody can unpack the middle of a file without everything before it. But ICE has to jump around in a program, or in an archive in an archive. So it leaves up to 64 bookmarks on its way, and goes on from the nearest one. A file of any size needs about 6 MB for that |
| The rules also look at the archive itself | A file that isn't packed can be in plain sight there, also if it isn't on the list |

If ICE couldn't look into everything, the archive isn't clean. The scan counts those, and `--show-errors` shows why:

```text
incomplete: C:\Users\me\Downloads\photos.zip
    2 files in it need a password, so ICE can't look into them
```

## Which files are in it?

That sounds like a simple question, but there are two answers. A ZIP file has a list of its files at the end. And in front of each file, there is a small header that says the same once more. If the two are different, every program does something else. Attackers use that, so that the scanner sees harmless files and the user gets other ones.

A test on GitHub's Windows machine asked the programs themselves, on 30 December 2026:

| What somebody has done to the archive | Explorer | PowerShell 7 | 7-Zip | `tar.exe` in Windows |
| --- | --- | --- | --- | --- |
| Put two archives into one file | Shows nothing | Shows nothing | The files of the first one | The files of the second one |
| Cut off the last two bytes | Unpacks it | Refuses it | Unpacks it | Unpacks it |
| Cut off the whole list | Shows nothing | Refuses it | Unpacks it | Unpacks it |
| The list says that the file is called `a.txt`, and its header says `b.exe` | `a.txt` | `a.txt` | `b.exe` | `b.exe` |
| Say that a normal file needs a password | Asks for it | Unpacks it | It depends on where that is | It depends on where that is |
| Use a method from before 1993 | Unpacks it | Refuses it | Knows two of three | Makes an empty file |

So ICE doesn't choose. It looks at everything that any program could unpack:

- all files on the last list
- a file once more, if its own header says that it's packed in another way
- files that aren't on the list. ICE searches for their headers in every part of the archive that nobody has explained

If a file has several names, ICE reports the one that lies.

## Methods that nobody uses anymore

Before DEFLATE came out in 1993, there were three other methods: Shrink, Reduce and Implode. Today, most libraries refuse them. But Explorer still unpacks all three, so somebody could use them to hide something from a scanner. ICE knows them too. These need the whole file in memory, and that's no problem, because files were small in those days. If one is over 8 MB, ICE leaves it out and calls the archive suspicious.

DEFLATE has a brother called Deflate64. Explorer uses it for files over 2 GB, so that one isn't rare.

Some programs can also use LZMA, BZip2 and others in a ZIP file. Explorer doesn't know those, but 7-Zip and `tar.exe` do. ICE says how many of them there were.

## Limits

Somebody can make a file with 42 KB that unpacks to more than any disk can hold. Such zip bombs are made to keep a scanner busy, or to fill the memory. ICE stops at these limits, and calls the archive suspicious:

| What | Limit |
| --- | --- |
| Everything that comes out of it, also out of the archives in there | 1 GB, and 100 times the size of the archive. Every file counts as 8 KB more |
| Archives in archives | 8 |
| Time | 2 minutes, and one second for every 4 MB |

There can also be a million files on a list. If there are more, ICE looks at the first million and says so.

## Attacks

Every row is an automated test, some of them with smaller numbers.

| Attack | What happens |
| --- | --- |
| 44 KB that unpack to 65,536 GB | ICE stops after 3 seconds, and calls the archive suspicious |
| Thousands of names for the same packed file | Each one counts, so ICE stops as well |
| Millions of empty files, or of empty blocks in one of them | The same |
| An archive in an archive in an archive, without an end | ICE stops after 8 |
| Two archives in one file | ICE looks at both |
| Damage the list, or cut off the end | ICE searches for the files |
| Leave a file out of the list | ICE finds it, and `ice inspect` calls it hidden |
| Say in the header that a file is packed in another way than on the list | ICE looks at both versions |
| Say that a normal file needs a password | ICE tries to unpack it anyway, and nearly always notices the lie |
| Give a file two names | ICE reports the one that lies |
| Put a program in front of the archive, or a picture | ICE looks at the program and at the archive |
| Fill the archive with things that only look like files, to make ICE slow | ICE checks a header before it reads more, and needs a few seconds at most |
| Take over the worker, and report files without an end | ICE ends the worker, and calls the archive suspicious |

## False alarms

Before version 0.2, ICE only looked at such files from the outside. So there was a lot of harmless code that its rules had never seen.

| Harmless files | Reports |
| --- | --- |
| The 2,443 most popular Python packages with code for Windows | One. [impacket](https://github.com/fortra/impacket) is a tool for attacks on networks, and three of its scripts hide a PowerShell command |
| 518 ZIP files that people download from projects on GitHub, 10.3 GB with 151,753 files in them | None |

It didn't start like that. At first, the rules for malware families reported 8 of those 518, and [SciPy](https://scipy.org), a library for mathematics that millions of people use. They even reported the Visual Basic compiler that comes with Windows, as soon as it was in a ZIP file. On the disk, ICE recognises Microsoft's signature, so nobody had noticed. That's why code from libraries that everybody can use [isn't in the rules anymore](../third_party/families/README.md#code-that-everybody-uses).

ICE can't check the signature of a program in an archive, because Windows only does that for files on the disk. A signature could be genuine or a fake. So ICE takes away 100 points for it, and looks again as soon as somebody unpacks the program.

## Numbers

| What | Result |
| --- | --- |
| Archives that ICE and Python's `zipfile` read in the same way | All 1,457 that are intact, with 293,441 files. They come from GitHub's Windows machine, Python packages, Java programs and other tools |
| Speed of the unpacker, for one core of a Linux machine | 475 to 650 MB per second. [zlib](https://zlib.net) gets through 570 to 825 |
| Damaged archives from the fuzzers | More than two million, without a crash at the end |

Every pull request that changes the reader repeats the first row on GitHub, with as many archives as fit into 15 minutes. The [workflow](../.github/workflows/compare-with-zipfile.yml) for that is called **compare with zipfile**.

[Speed and memory](speed.md#zip-files) shows how long a scan takes.

## What went wrong on the way

- **A mistake with archives over 4 GB.** ICE used memory that it had already given back. The fuzzer didn't find that in 90,000 archives, because all of them started small. Then hundreds of deliberate mistakes went into the code, to see whether a test notices each of them. One of the new tests for that found the real one. Now the fuzzer also knows the numbers for large archives, and it finds this mistake in less than a second.
- **A small archive could keep ICE busy for hours.** It only had to be full of things that look important: thousands of false ends, false headers, or names with 64 KB. Now ICE looks twice before it does more work.
- **A sleeping PC looked like an attack.** If somebody closed a laptop in the middle of a large file, the clock went on, and ICE thought that the rules had needed hours. Now a single step never counts for more than half of the time.
- **Explorer knew more than ICE.** Most libraries refuse the three methods from before 1993, and so did ICE at first. Then the test on Windows showed that Explorer still unpacks all of them.

## What it can't do yet

- Look into RAR, 7z, TAR and CAB archives, or into disk images such as ISO files
- Look into files with a password
- Unpack LZMA, BZip2 and other methods that Windows doesn't know either
