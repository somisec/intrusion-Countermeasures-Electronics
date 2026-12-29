# What is inside a program

Much of today's malware is packed: its real code is squeezed or encrypted, and only comes out when it runs. So no rule can recognise it in the file. But a packed program looks different from a normal one, and for that, ICE has to know how a program is built. This is the first step. `ice inspect` shows what ICE sees:

```powershell
.\ice.exe inspect C:\Users\me\Downloads\setup.exe
```

A scan looks for the same things. [The score](score.md) turns them into points, and says why.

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
| It only starts a program in Python | PyInstaller has packed a script together with everything that it needs. ICE only sees the small program in front of it, and that one is always the same |

## How it works

| Choice | Reason |
| --- | --- |
| A parser of its own | It's small, so one person can check it, and it has to see what Windows sees. For attackers, the parser of a security program is a target |
| It only runs in the [sandbox](sandbox.md) | If there is still a mistake in it, a file that uses it can't get anywhere |
| ICE checks everything again that the worker says | A program that takes over the worker could send anything |
| Every number gets checked before ICE uses it | Everything in the file can be wrong, on purpose or not |
| There is a limit for everything | 65,536 functions, 2 MB of names, 256 MB for the entropy. Otherwise, a small file could keep ICE busy for hours |
| For a section over 1 MB, ICE takes 16 pieces from all over it | That's enough to see whether it looks random, and it saves time |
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
| 2,048 sections that are all the same 200 MB | ICE measures 256 MB in total, and that takes 0.2 seconds |
| Take over the worker and send details that nobody asked for | ICE ends the worker and calls the file suspicious |
| Show ICE other functions than Windows | ICE reads the lists [exactly like Windows](#what-windows-really-does) |

## What Windows really does

A program can have headers that mislead other programs, while Windows still starts it. Then ICE would show harmless functions, and the program would use other ones. Books and websites describe the format, but not what Windows does with strange numbers in it. So a test asks Windows itself: `tests/windows_loader_test.cpp` makes 28 tiny programs, each with one oddity, and lets Windows start them. ICE has to find the function in them exactly when Windows does.

| Oddity | What Windows does, and ICE as well |
| --- | --- |
| A section seems to start or end at an odd place in the file | It rounds the start down to 512 bytes, and the end up to the next step |
| There are more than 16 lists in the headers | It only looks at 16 |
| The list of libraries doesn't start in a section | It ignores the list, unless the headers name the place for the addresses of the functions |
| A library has two lists of functions, and they are different | The first one counts, even if it's in the headers. The second one only counts if the first one is missing or outside of the program |
| The second list is empty | It doesn't load the library, whatever the first one says |
| An entry without a name, or without a second list | The list of libraries ends there |
| There are 65,535 sections | That's allowed. ICE looks for the lists in all of them, but only shows the first 2,048 |

If a program has a list that Windows ignores, ICE says so. None of the programs below has one.

The answers are the same on Windows Server 2022 and 2025, for 64-bit and 32-bit programs. The test only runs on GitHub, because Defender could mistake such programs for malware. The rules for drivers can't be checked that way, because Windows only loads those with a signature.

## Numbers

| What | Result |
| --- | --- |
| Programs that ICE and the Python library [pefile](https://github.com/erocarrera/pefile) read in the same way | All of more than 18,000: about 15,500 in `System32`, `SysWOW64`, .NET and Git on GitHub's Windows machine, and 3,229 others from Wine, Python packages and Qt. They are for x86, x64, ARM and ARM64 |
| Problems that ICE reported in those programs | None |
| Time for one of them | 0.6 milliseconds on average, and 13 for the slowest one |
| Damaged programs from the fuzzer | More than 14 million, without a crash |
| Mistakes that somebody made in the parser on purpose, to see if a test notices | 60. The tests noticed 42 at first, and 58 after adding more. The other two make no difference |

Every pull request that changes the parser repeats the first row on GitHub. The [workflow](../.github/workflows/compare-with-pefile.yml) for that is called **compare with pefile**.

## What went wrong on the way

- **Two rules of Windows were different than expected.** The parser followed what is known about older versions. The first run of the test that asks Windows found both, and more questions found a third one: malware could have added libraries that look harmless, but that Windows never loads.
- **A normal library was over the limit.** `Qt5Gui.dll` offers 25,323 functions, and their names take 1.4 MB. The first limit was 1 MB.
- **pefile isn't always right either.** In four of Microsoft's own libraries it stopped after about 10,700 functions, because many of them share their code. ICE found all 14,000.
- **A library from 2003 looked damaged.** Visual C++ 6 wrote some lists in a different way, and ICE only knew half of the difference. Looking for false alarms in more than 70,000 harmless programs found it.
- **Libraries for .NET on Linux looked damaged.** Their sections are closer together than Windows allows, and ICE read them like a small driver.
- **The tests looked better than they were.** All of them passed, but 18 mistakes on purpose went unnoticed. With one of them, ICE would have shown libraries that Windows never loads.

## What it can't do yet

- Look into the code of .NET programs, or into the pictures and texts that a program carries
- Unpack anything
