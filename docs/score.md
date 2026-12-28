# The score

Rules only find malware that somebody has seen before. The score can also notice something new, because it looks at how a program is built and what it's able to do. Nearly every suspicious sign gives 40 points. ICE warns from 100 on, so it takes three of them:

```text
suspicious: C:\Users\me\Downloads\setup.exe
    score: 120 points, because its real code seems to be hidden, and it isn't built like most programs. ICE warns from 100 on
        +40: a part of its code looks random (.text)
        +40: it can change its own code (.text)
        +40: two sections have the same name (.text)
```

It's a warning and not a proof, so ICE never moves such a file. `ice inspect` shows the score of every program, together with who has signed it.

## How much malware it finds

**28% of all malware, with a false alarm for one in 5,600 harmless files.** On a Windows machine with 276 popular free programs, there was no false alarm at all.

| | Malware with a warning | Harmless files with a warning |
| --- | --- | --- |
| 32-bit programs without a signature | 38% | 0.15% |
| 64-bit programs without a signature | 20% | 0.11% |
| Programs for .NET without a signature | 21% | 0.22% |
| Libraries and drivers without a signature | 0.8% | 0.001% |
| Files with a signature | None | None |
| **All files** | **28%** | **0.018%** |
| All files, only from September to December 2024 | 35% | 0.015% |
| 89,590 programs and libraries on GitHub's Windows machine, with 276 free programs | | **None** |

These numbers come from [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024) ([paper](https://arxiv.org/abs/2506.05074)). It describes 5.8 million Windows programs and libraries that people have uploaded to VirusTotal from September 2023 to December 2024, and half of them are malware. There are only descriptions in it, such as the names of the sections and how random each one is, but no files. So nobody had to touch real malware for this. The descriptions don't say whether a signature is genuine. Here, all of them count as genuine, although many of those on malware aren't.

It depends a lot on the malware:

| ICE warns about | Family |
| --- | --- |
| Nearly all | Glupteba (99%), Berbew (96%), Mimikatz (95%), Allaple (89%) |
| Many | Blackmoon (79%), Amadey (68%), RisePro (60%), Stealc (48%), Expiro (45%) |
| Some | AsyncRAT (31%), Lumma (29%), Agent Tesla (21%), Remcos (21%), RedLine (13%), XWorm (11%), Emotet (10%) |
| Hardly any | SmokeLoader (4%), Cobalt Strike (3%), TrickBot (2%), XMRig (0%) |

- A few families have a huge number of copies. **If every family counts the same, it's only 14%.**
- Of 4,868 files that no scanner on VirusTotal had found at first, ICE warns about **0.1%**.

So the score finds malware that hides its code in a clumsy way. Careful malware looks like a normal program, and it takes something else to find that.

## The signs

None of them proves anything. The last columns say how many programs have each one, always without a signature: the malware and the harmless programs from VirusTotal, and 5,380 programs on the PC from above. A question mark means that EMBER2024 doesn't say.

| Sign | Why it matters | Malware | Harmless | On a PC |
| --- | --- | --- | --- | --- |
| **Its real code seems to be hidden** | | | | |
| A part of its code looks random | Normal code has patterns. Packed or encrypted code has none | 43% | 0.8% | 0.7% |
| It can change its own code | A packed program needs that to unpack itself | 55% | 0.9% | 0.7% |
| A part that it can change looks random | That's where the packed code often is | 37% | 1.1% | 0.8% |
| A large part of its data looks random | There can be another program in there. Mostly, it's a picture | 12% | 5.5% | 0.5% |
| A special program has hidden its code | Such as VMProtect or Themida | 1.7% | 0.01% | None |
| **It isn't built like most programs** | | | | |
| It doesn't start where programs normally do | Packers and viruses put their own code at the end | 8% | 0.4% | 0.02% |
| A section has a strange name | Compilers give them names such as `.text` | 8% | 0.4% | None |
| Two sections have the same name | Hardly any compiler does that | 17% | 0.3% | 0.2% |
| It has no icon, no version and nothing else like that | Nearly every finished program has something of it. Small tools often don't | 28% | 7% | 23% |
| More than half of the file comes after its end | Windows doesn't even load that part. Installers have their files there, but those are packed, and then it doesn't count | 19% | 5% | 0.6% |
| **It seems to mislead programs that look into it** | | | | |
| It has a list of functions that Windows ignores (80 points) | Only scanners look at it. See [inside programs](inside-programs.md#what-windows-really-does) | ? | ? | None |
| Its list of functions is damaged | A compiler doesn't make mistakes there | ? | ? | None |
| **It's able to do what malware often does** | | | | |
| It can put code into other programs | Malware hides in there. Debuggers do it too | 3% | 2.6% | 0.9% |
| It can download a file and start it | Only the simplest way counts, because malware likes it | 0.9% | 0.6% | 0.1% |
| **Its signature doesn't fit** | Somebody has changed the program, or cut the signature out of another one | ? | ? | ? |

The first and the third sign only count if the part is more than a twentieth of the program. ffmpeg, for example, has a small table that looks random, and many free programs come with a copy of ffmpeg.

On the PC, most of the programs that hide their code are packed with UPX. ICE leaves those out, see [below](#what-takes-points-away).

Programs for .NET are built in a different way, so they have their own signs. There are only four, and here it matters which ones a program has:

| Sign | Points | Why it matters | Malware | Harmless | On a PC |
| --- | --- | --- | --- | --- | --- |
| It doesn't say where its debug information is | 60 | Visual Studio normally adds that. Tools that hide the code of a program remove it | 58% | 10% | 76%, nearly all of them made by Chocolatey |
| A large part of it looks completely random | 40 | The pictures are in the same place as the code, so this needs more than above | 23% | 2% | None |
| Somebody has added something after its end | 40 | No compiler for .NET does that | 18% | 2.5% | None |
| It has more sections than the compilers for .NET make | 20 | They make three at most | 11% | 4% | None |

## What takes points away

| | Points | Why |
| --- | --- | --- |
| It's packed with UPX or another well-known packer | 80 at most for the first two groups | Many harmless tools are packed, for example Rufus, GPU-Z and ImgBurn. A packer leaves up to five signs, but that's only one property. This limit costs one percentage point of the malware |
| Nobody can start it directly | -120 | It's a library or a driver. Packed libraries are nothing special. CDBurnerXP has one with five signs |
| It has a genuine signature | -200 | Many companies hide the code of their programs. Among signed programs, 0.8% of the harmless ones have three signs or more, and only 7.5% of the malware. That's not enough of a difference |

An attacker can use the first one, by packing malware with UPX. ICE has to learn how to look behind it. The other two help less: nobody can start a library with a double-click, and for a genuine signature, criminals have to steal a certificate or buy one.

## Why nearly all signs give the same points

At first, the points were guesses, and there was a maximum for every kind of sign. **With them, ICE found 0.5% of the malware.** Measuring showed two mistakes:

- The maximum was there to protect packed harmless programs. But most malware is packed too, and nearly all of it ended up at 80 points.
- Some signs sounded dangerous, but harmless programs have them nearly as often. The keys, the screen and the internet together, for example: 1.5% of the malware, and 0.9% of the harmless files.

Then a computer tried to find the best points for more than two million programs. They found 41.1% of a part of the malware, and equal points found 40.5%. So all signs are worth the same now, because that's easier to understand.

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

This copies `git.exe`, puts random bytes in the place of its code and changes a letter in the name of a section. So the copy can't do anything anymore, but it has three signs, because the signature doesn't fit either:

```powershell
mkdir C:\ice-test
$program = [IO.File]::ReadAllBytes("C:\Program Files\Git\cmd\git.exe")
$random = [byte[]]::new(13000)
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
$random.CopyTo($program, 1024)
$headers = [BitConverter]::ToInt32($program, 60)
$program[$headers + 264] = 1
[IO.File]::WriteAllBytes("C:\ice-test\scrambled.exe", $program)
.\ice.exe scan C:\ice-test
```

## Attacks

All of this was tried with harmless programs.

| Attack | What happens |
| --- | --- |
| Pack a program with UPX | 80 points, and no warning. That's on purpose, see above |
| Then give the packed parts normal names | 120 points, and a warning |
| **Then give them normal rights too** | **40 points** |
| **Or fill them up with zeros, so that they don't look random** | **40 points** |
| **Look up the dangerous functions while the program runs** | **40 points less.** Nothing in the file shows them anymore |
| Put the signature of Git into another program | "Wrong", and 40 points more |
| Make a certificate for "Microsoft Windows" at home | "Doubtful". It doesn't take any points away |
| Take over the worker, and let it say the same sign a hundred times | ICE doesn't accept that |

Every trick in bold takes away a sign or two, and none of them is hard. Stage 4 looks at what a program does while it runs, and that is much harder to hide.

## Numbers

| What | Result |
| --- | --- |
| A normal scan of 74,186 files on GitHub's machine, with the rules and the score together | No warning |
| Small programs that somebody has just built with Visual Studio, MinGW, .NET, Go, Rust, Nim, Zig, Deno, Bun, AutoIt or PyInstaller | 40 points for most of them, because they have no icon and no version. 80 at most |
| New installers made with NSIS, Inno Setup and IExpress | 40 points at most |
| Time for one program during a scan | About 0.1 milliseconds |
| Time for a whole scan | 3% more for `C:\Windows\System32`, where nearly every file is a program. Up to 2% more for other folders |
| Damaged programs and messages from the fuzzer | 2.5 million more, without a crash |
| Mistakes that somebody made on purpose, to see if a test notices | 108. The tests missed four of them at first, and none after adding more |

## What went wrong on the way

- **The first points were guesses,** and they found next to nothing. See [above](#why-nearly-all-signs-give-the-same-points).
- **UPX didn't show up in EMBER2024** at first. All names of sections are in small letters there, and the count was looking for `UPX0`.
- **ffmpeg looked packed, but it isn't.** There was no false alarm on the PC that helped to choose the points. Then came 187 more free programs that they had never seen, and Streamlink's copy of ffmpeg got a warning. That's why small parts don't count anymore.
- **A harmless library looked damaged,** and got 40 points for it. It wasn't the library: ICE read a format from 2003 in the wrong way.
- **Measuring took too long.** At first, ICE read every program a second time to see how random it is. Now it only looks at the parts that matter for a sign, and only at pieces of the large ones.

## What it can't do yet

- **Find malware that looks like a normal program.** In an experiment, a learned model could do that a lot better: 400 decision trees that look at 260 properties found 88% of the malware without a signature, with a false alarm for one in 1,000 harmless files. That was without the programs for .NET. ICE finds 40% of the same malware.
- **Look behind UPX.** 9% of the 32-bit malware is packed with it.
- Look into the code of .NET programs
- Look into installers
- Notice that a program says it's from Microsoft when it isn't
