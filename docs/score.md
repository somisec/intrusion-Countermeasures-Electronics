# The score

Rules only find malware that somebody has seen before. The score can also notice something new, because it looks at how a program is built and what it's able to do. From 100 points on, ICE warns, and it says where the points come from:

```text
suspicious: C:\ice-test\scrambled.exe
    score: 146 points, because it isn't built like most programs, its real code seems to be hidden, and its signature doesn't fit. ICE warns from 100 on
        +78: how it's put together (11 sections, and it starts in \x01text): it can change its own code, a section has a strange name
        +37: how random its parts are (\x01text: 7.96 of 8): a part of its code looks random
        -4: how large its parts are (42 KB in the file, and 328 KB in memory)
        -5: the functions that it uses (84 from 13 libraries)
        +40: somebody has changed it since Johannes Schindelin signed it, or the signature comes from another program
```

It's a warning and not a proof, so ICE never moves such a file. `ice inspect` shows the score of every program, together with who has signed it.

## Where the points come from

| | Points | Why |
| --- | --- | --- |
| What the [learned model](learned-model.md) says | Up to about 400 | It has compared 1.8 million programs, and half of them were malware |
| It has a list of functions that Windows ignores | 80 | Only scanners look at it. See [inside programs](inside-programs.md#what-windows-really-does) |
| It has more than 2,048 sections | 80 | In more than a million harmless files, the most were 41. ICE doesn't look at more than 2,048, so somebody could hide the real ones behind the others |
| Its list of functions is damaged | 40 | A compiler doesn't make mistakes there |
| Its signature doesn't fit | 40 | Somebody has changed the program, or cut the signature out of another one |
| It's packed with UPX, PyInstaller or another well-known packer | -50 | Many harmless tools are packed, for example Rufus, GPU-Z and ImgBurn. The model finds that suspicious, because most packed programs on VirusTotal are malware |
| It has a genuine signature | -200 | For that, criminals have to steal a certificate or buy one |
| It has a signature, but it's in an [archive](zip-files.md) | -100 | Windows only checks the signature of a file on the disk. As soon as somebody unpacks the program, it gets the 200 points or the 40 |

The model doesn't know programs for .NET. For those, ICE [counts signs](#programs-for-net).

## How much malware it finds

**65% of all malware, with a wrong warning for one in 13,500 harmless files.** Before the learned model, it was 35%, and one in 6,600.

| | Malware with a warning | Harmless files with a warning |
| --- | --- | --- |
| 32-bit programs without a signature | 79.4% of 305,358 | 0.032% of 37,870 |
| 64-bit programs without a signature | 74.8% of 107,452 | 0.069% of 14,524 |
| Libraries and drivers without a signature | 55.2% of 29,014 | 0.005% of 156,648 |
| Programs for .NET without a signature | 24.0% of 54,024 | 0.36% of 2,792 |
| Everything else, above all files with a signature | None | None |
| **All files** | **65.1%** of 540,000 | **0.007%** of 540,000 |

These are the 1.1 million files from the last twelve weeks of [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024), which describes what people have uploaded to VirusTotal. It doesn't say whether a signature is genuine. Here, all of them count as genuine, although many of those on malware aren't.

A normal PC is different from VirusTotal. Among 629 free programs that the model had never seen, ICE was wrong about two. [The learned model](learned-model.md#on-a-normal-pc) has more about that, and about which malware it finds.

## The signs

These explain what the points of the model mean. They don't give any of their own, because the model already looks at the same things. The last columns say how many programs have each one, always without a signature: the malware and the harmless programs in EMBER2024, and 5,380 programs on a Windows machine with 276 popular free programs.

| Sign | Why it matters | Malware | Harmless | On a PC |
| --- | --- | --- | --- | --- |
| **How random its parts are** | | | | |
| A part of its code looks random | Normal code has patterns. Packed or encrypted code has none | 43% | 0.8% | 0.7% |
| A part that it can change looks random | That's where the packed code often is | 37% | 1.1% | 0.8% |
| A large part of its data looks random | There can be another program in there. Mostly, it's a picture | 12% | 5.5% | 0.5% |
| A special program has hidden its code | Such as VMProtect or Themida | 1.7% | 0.01% | None |
| **How it's put together** | | | | |
| It can change its own code | A packed program needs that to unpack itself | 55% | 0.9% | 0.7% |
| It doesn't start where programs normally do | Packers and viruses put their own code at the end | 8% | 0.4% | 0.02% |
| A section has a strange name | Compilers give them names such as `.text` | 8% | 0.4% | None |
| Two sections have the same name | Hardly any compiler does that | 17% | 0.3% | 0.2% |
| It has no icon, no version and nothing else like that | Nearly every finished program has something of it. Small tools often don't | 28% | 7% | 23% |
| **How large its parts are** | | | | |
| More than half of the file comes after its end | Windows doesn't even load that part. Installers have their files there, but those are packed, and then it doesn't count | 19% | 5% | 0.6% |
| **The functions that it uses** | | | | |
| It can put code into other programs | Malware hides in there. Debuggers do it too | 3% | 2.6% | 0.9% |
| It can download a file and start it | Only the simplest way counts, because malware likes it | 0.9% | 0.6% | 0.1% |

Random code only counts if the part is more than a twentieth of the program. ffmpeg, for example, has a small table that looks random, and many free programs come with a copy of ffmpeg.

## Programs for .NET

They are built in a different way, so they have their own signs. There are only four, and these still give points:

| Sign | Points | Why it matters | Malware | Harmless | On a PC |
| --- | --- | --- | --- | --- | --- |
| It doesn't say where its debug information is | 60 | Visual Studio normally adds that. Tools that hide the code of a program remove it | 58% | 10% | 76%, nearly all of them made by Chocolatey |
| A large part of it looks completely random | 40 | The pictures are in the same place as the code, so this needs more than above | 23% | 2% | None |
| Somebody has added something after its end | 40 | No compiler for .NET does that | 18% | 2.5% | None |
| It has more sections than the compilers for .NET make | 20 | They make three at most | 11% | 4% | None |

A library for .NET gets 120 points less, because nobody can start it directly.

## Who has signed it

Most programs carry a signature inside. For most files of Windows, and for many drivers, the signature is in a list in the Windows folder. ICE asks Windows about both.

| Result | Meaning |
| --- | --- |
| Genuine | Windows knows who vouches for the name, and nobody has changed the file since |
| Wrong | The signature belongs to other contents |
| Doubtful | Windows doesn't trust it. Anybody can make a signature that says "Microsoft Windows". It can also be a harmless one that is too old |
| None | That's normal for many free programs |

ICE never goes online for this. So it doesn't notice if a certificate has been withdrawn, unless Windows already knows about it.

The check usually takes up to 40 milliseconds, so a scan only does it if it can make a difference. That's the case for fewer than one in 100 programs.

## See a warning

These commands make the program from the example at the top. They copy `git.exe`, put random bytes in the place of its code, change a letter in the name of that part, and let the program change it. So the copy can't do anything anymore. The signature doesn't fit either:

```powershell
mkdir C:\ice-test
$program = [IO.File]::ReadAllBytes("C:\Program Files\Git\cmd\git.exe")
$random = [byte[]]::new(13000)
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
$random.CopyTo($program, 1024)
$headers = [BitConverter]::ToInt32($program, 60)
$program[$headers + 264] = 1
$program[$headers + 303] = 0xE0
[IO.File]::WriteAllBytes("C:\ice-test\scrambled.exe", $program)
.\ice.exe scan C:\ice-test
```

## Attacks

[The learned model](learned-model.md#what-an-attacker-can-do) has the attacks on the model. These are on everything around it, and all of them were tried with harmless programs:

| Attack | What happens |
| --- | --- |
| Put the signature of Git into another program | "Wrong", and 40 points more |
| Make a certificate for "Microsoft Windows" at home | "Doubtful". It doesn't take any points away |
| Show scanners a harmless list of functions, and use another one | 80 points more |
| Take over the worker, and let it say the same thing a hundred times, or give 10,000 points | ICE doesn't accept that |

## How the points got here

**At first, they were guesses.** Every sign had its own points, and there was a maximum for every kind of sign. ICE found 0.5% of the malware like that. Then EMBER2024 showed two mistakes: the maximum protected packed malware most of all, and some signs that sounded dangerous were just as common in harmless programs.

**Then they were measured.** Nearly every sign gave 40 points, so it took three of them for a warning. That found 35% of all malware from the last months of 2024. A computer looked for better points for these signs, and there were none.

**Now, most of them are learned.** Counting a few signs throws a lot away. How random the code is, for example, became a yes or a no. The model uses the number, together with a hundred others.

The other points still follow from measuring. Without the 50 points for packers, every fifth harmless program that is packed would get a warning. With them, it's one in 20, and ICE still warns about 62% of the malware that is packed with UPX and the like, and 44% of the malware from PyInstaller.

## Numbers

| What | Result |
| --- | --- |
| A normal scan of 74,186 different programs and libraries on GitHub's machine, with the rules and the score together | No warning |
| Small programs that somebody has just built with Visual Studio or MinGW, and ICE itself | 46 points at most |
| Time for one program during a scan | 0.5 milliseconds. Before, it was 0.2 |
| Time for a whole scan | No difference that anybody could measure, not even for `C:\Windows\System32`, where nearly every file is a program. That goes for files in memory, and also if Windows has to read all of them from the disk first |
| Memory | No difference either. `ice-worker.exe` is 0.6 MB larger |
| Damaged programs and messages from the fuzzer | 11 million more, without a crash |
| Mistakes that somebody made on purpose, to see if a test notices | 180. The tests missed 35 of them at first. Now, they only miss two that make no real difference |

## What went wrong on the way

- **UPX didn't show up in EMBER2024** at first. All names of sections are in small letters there, and the count was looking for `UPX0`.
- **ffmpeg looked packed, but it isn't.** There was no false alarm on the PC that helped to choose the points. Then came 187 more free programs that they had never seen, and Streamlink's copy of ffmpeg got a warning.
- **A harmless library looked damaged,** and got 40 points for it. It wasn't the library: ICE read a format from 2003 in the wrong way.
- **Measuring took too long.** At first, ICE read every program a second time to see how random it is. Now it only looks at pieces of the large parts.

## What it can't do yet

- **Look behind UPX and PyInstaller.** 9% of the 32-bit malware is packed with UPX, and 4% of all malware is made with PyInstaller.
- Look into the code of .NET programs
- Look into installers
- Notice that a program says it's from Microsoft when it isn't
