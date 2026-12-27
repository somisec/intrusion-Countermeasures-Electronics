# What is inside a program

Much of today's malware is packed: its real code is squeezed or encrypted, and only comes out when it runs. So no rule can recognise it in the file. But a packed program looks different from a normal one, and for that, ICE has to know how a program is built. This is the first step. `ice inspect` shows what ICE sees:

```powershell
.\ice.exe inspect C:\Users\me\Downloads\setup.exe
```

A scan doesn't use any of this yet. The next step is a score that does, and that says why.

## What to look for

[Stage 2](stage-2.md#the-attack-that-works) packed a harmless program with UPX, and the rules couldn't see its code anymore. This is the same program, before and after:

| | Before | Packed |
| --- | --- | --- |
| Sections | 10, all with usual names such as `.text` | 3: `UPX0`, `UPX1` and `UPX2` |
| Entropy of the code | 6.35 | 7.86, so it's compressed |
| Sections that Windows can both write to and run | None | 2, because it unpacks itself in there |
| A section to run with nothing in the file | None | `UPX0` is empty, and gets 53 KB in memory |
| Functions that it uses | 48 | 5. The rest only shows up when it runs |

None of these proves anything. Many harmless programs are packed as well.

| `ice inspect` shows | Meaning |
| --- | --- |
| Sections | Windows loads a program in pieces: the code, the texts, the pictures and so on. The table says what Windows can do with each one |
| Entropy | How random the bytes are, from 0 to 8. Texts are at 4 or 5, code at about 6. Compressed or encrypted data is close to 8 |
| What it uses | The functions of Windows and of other libraries. They hint at what a program can do. `--functions` shows their names |
| What it offers | Functions for other programs, above all in a DLL |
| What comes after the last section | Windows doesn't load this part. Installers keep their files there, but it's also a place to hide something |

## How it works

| Choice | Reason |
| --- | --- |
| A parser of its own | It's small, so one person can check it, and it has to see what Windows sees. For attackers, the parser of a security program is a target |
| It only runs in the [sandbox](sandbox.md) | If there is still a mistake in it, a file that uses it can't get anywhere |
| ICE checks everything again that the worker says | A program that takes over the worker could send anything |
| Every number gets checked before ICE uses it | Everything in the file can be wrong, on purpose or not |
| There is a limit for everything | 2,048 sections, 65,536 functions, 2 MB of names. Otherwise, a small file could keep ICE busy for hours |
| If a part is damaged, ICE still shows the others | And it says what is wrong |
| Names only have letters that everybody can see | Everything else turns into something like `\x1b`. A name can't change the colours of the window, or look like a message from ICE |

## Attacks

Every row is an automated test, some of them with smaller numbers.

| Attack | What happens |
| --- | --- |
| Cut off the file, at every single byte | ICE shows what is left, or says why it can't |
| Put very large and very small numbers in every place of the headers and lists | The same. No crash, and every answer still passes ICE's own checks |
| Lists and names without an end | ICE stops at the limit |
| Names spread all over a huge file, so that ICE has to jump around in it | ICE stops after 8,192 pieces of the file |
| 2,048 sections that are all the same 200 MB | ICE measures 256 MB in total, and that takes 0.6 seconds |
| Let a section seem to start somewhere else | Windows rounds that number, and so does ICE |
| Hide the list of functions behind the end of a section, or in the wrong list | ICE looks where Windows looks |
| Add wrong entries after the end of a list | ICE stops where Windows stops |
| Take over the worker and send details that nobody asked for | ICE ends the worker and calls the file suspicious |

For the last rows, it matters what Windows really does. `tests/windows_loader_test.cpp` doesn't take anybody's word for it: it makes tiny programs with such oddities and lets Windows start them. They only run on GitHub, because Defender could mistake them for malware.

## Numbers

| What | Result |
| --- | --- |
| Programs that ICE and the Python library [pefile](https://github.com/erocarrera/pefile) read in exactly the same way | All 3,229, from Wine, .NET, Python packages, Qt and others. For x86, x64, ARM and ARM64 |
| Problems that ICE reported in those programs | None |
| Time for one of them | 1 millisecond on average, and 32 for the largest one with 190 MB |
| Damaged programs from the fuzzer | More than 10 million, without a crash |
| Mistakes that somebody made in the parser on purpose, to see if a test notices | 44. The tests noticed 28 at first, and 43 after adding more. The last one changes nothing about the result |

Every pull request that changes the parser repeats the first row with all programs in `C:\Windows\System32`. The [workflow](../.github/workflows/compare-with-pefile.yml) for that is called **compare with pefile**.

## What went wrong on the way

- **A normal library was over the limit.** `Qt5Gui.dll` offers 25,323 functions, and their names take 1.4 MB. The first limit was 1 MB.
- **Libraries for .NET on Linux looked damaged.** Their sections are closer together than Windows allows, and ICE read them like a small driver.
- **The tests looked better than they were.** All of them passed, but 16 mistakes on purpose went unnoticed. With one of them, ICE would have shown libraries that Windows never loads.

## What it can't do yet

- Say whether something is suspicious. For now, it only shows facts
- Look into the code of .NET programs, or into the pictures and texts that a program carries
- Check whether the signature is genuine
- Unpack anything
