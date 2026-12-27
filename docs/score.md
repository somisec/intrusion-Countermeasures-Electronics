# The score

Rules only find malware that somebody has seen before. The score can also notice something new, because it looks at how a program is built and what it's able to do. Every suspicious sign gives points, and from 100 on, ICE warns about the program and says why:

```text
suspicious: C:\Users\me\Downloads\setup.exe
    score: 100 points, because its real code seems to be hidden, and it's able to do what malware often does. ICE warns from 100 on
        +60: a part of its code looks random (.text)
        +40: it can put code into other programs (WriteProcessMemory, CreateRemoteThread)
```

It's a warning and not a proof, so ICE never moves such a file. `ice inspect` shows the score of every program, together with who has signed it.

## The signs

None of them proves anything. The last column says how often each one shows up in harmless programs: in about 9,000 files that came with 115 popular free programs, such as VLC, Discord and OBS.

| Sign | Points | Why it matters | Harmless programs |
| --- | --- | --- | --- |
| **Its real code seems to be hidden** | **80 at most** | | |
| A part of its code looks random | 60 | Normal code has patterns. Packed or encrypted code has none | 0.10% |
| Most of it looks random (for .NET) | 45 | The same, but here the pictures are in the same place as the code | 0.28% |
| It doesn't say which functions it uses | 35 | Every program needs Windows for nearly everything. This one asks in secret | 0.01% |
| It can change its own code | 25 | A packed program needs that to unpack itself | 0.15% |
| It hardly says which functions it uses | 20 | It asks for the rest once it runs | 0.32% |
| It doesn't start where programs normally do | 20 | Packers and viruses put their own code in front | 0.10% |
| A large part of its data looks random | 20 | There can be another program in there. Mostly, it's a picture | 1.05% |
| It looks up functions while it runs | 15 | On its own that's normal, but not if it hardly uses any others | 0.30% |
| A section has a strange name | 15 | Compilers give them names such as `.text` | 0.03% |
| It has room for code that isn't in the file | 10 | The unpacked code goes there | 0.07% |
| It has the name of a packer in it | 10 | Such as UPX. Harmless programs use them too | 0.07% |
| **It seems to mislead programs that look into it** | **80 at most** | | |
| It has a list of functions that Windows ignores | 60 | Only scanners look at it. See [inside programs](inside-programs.md#what-windows-really-does) | None |
| Its list of functions is damaged | 40 | A normal compiler doesn't make mistakes there | None |
| **It's able to do what malware often does** | **80 at most** | | |
| It can put code into other programs | 40 | Malware hides in there. Debuggers and browsers do it too | 0.76% |
| It can download a file and start it | 35 | Only the simplest way counts, because malware likes it | 0.07% |
| It can watch what the user does, and send it away | 30 | Keys together with the screen or the clipboard, and the internet | 0.74% |
| It can read passwords | 15 | The ones that Windows keeps | 0.24% |
| **The signature** | | | |
| It doesn't fit | 40 | Somebody has changed the program, or cut the signature out of another one | |
| It's genuine | -50 | | |

## Why there is a maximum

A packer leaves many signs at once. The free tools Rufus and TeraCopy, for example, are packed, and have five to seven of them. But that's only one property, and a harmless one. So every kind of sign has a maximum of 80 points, and **no kind is enough for a warning on its own**. The tests check that.

Nothing takes points away except a genuine signature. Otherwise, an attacker could add whatever helps to any malware. And even a genuine signature only takes 50, because criminals steal certificates, or buy one.

## Who has signed it

Most programs carry a signature inside. For most files of Windows, and for many drivers, the signature is in a list in the Windows folder. ICE asks Windows about both.

| Result | Meaning |
| --- | --- |
| Genuine | Windows knows who vouches for the name, and nobody has changed the file since |
| Wrong | The signature belongs to other contents |
| Doubtful | Windows doesn't trust it. Anybody can make a signature that says "Microsoft Windows". It can also be a harmless one that is too old |
| None | That's normal for many free programs |

ICE never goes online for this. So it doesn't notice if a certificate has been withdrawn, unless Windows already knows about it.

The check usually takes up to 40 milliseconds, so a scan only does it if it can make a difference. That's the case for fewer than one in 500 programs.

## See a warning

This copies `git.exe` and puts random bytes in the place of its code. So the copy can't do anything anymore, but its code looks random and the signature doesn't fit:

```powershell
mkdir C:\ice-test
$program = [IO.File]::ReadAllBytes("C:\Program Files\Git\cmd\git.exe")
$random = [byte[]]::new(13000)
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
$random.CopyTo($program, 1024)
[IO.File]::WriteAllBytes("C:\ice-test\scrambled.exe", $program)
.\ice.exe scan C:\ice-test
```

ICE gives it 60 points for the code and 40 for the signature.

## Attacks

All of this was tried with harmless programs.

| Attack | What happens |
| --- | --- |
| Pack a program with UPX | 80 points, and no warning. That's on purpose, see above |
| Give the packed parts normal names and rights | Still 80. There are enough other signs |
| Fill the packed code up with zeros, so that it doesn't look random | Still 80 |
| Put the signature of Git into another program | "Wrong", and 40 points more. Together with a packer, that's a warning |
| Make a certificate for "Microsoft Windows" at home | "Doubtful". It doesn't take any points away |
| **Look up the dangerous functions while the program runs** | **0 points instead of 40.** Nothing in the file shows them anymore |
| Take over the worker, and let it say the same sign a hundred times | ICE doesn't accept that |

The one in bold gets past the score, and it only takes five lines of code. Stage 4 looks at what a program does while it runs, and that is much harder to hide.

## Numbers

| What | Result |
| --- | --- |
| Harmless programs that got a warning | None of more than 70,000: 62,390 on GitHub's Windows machine, and more than 10,000 that came with the 115 free programs. And that's without looking at their signatures |
| The highest score among them | 80, for 10 programs. Nine of them are packed |
| A normal scan of 74,180 files on GitHub's machine, with the rules and the score together | No warning |
| Programs that somebody has just built with Visual Studio, MinGW, .NET, Go, Rust or PyInstaller | 0 points. That goes for debug builds as well |
| Time for one program during a scan | 0.4 milliseconds |
| Time for a whole scan | 8% more for `C:\Windows\System32`, where nearly every file is a program. Up to 3% more for other folders |
| Damaged programs and messages from the fuzzer | 2.6 million more, without a crash |
| Mistakes that somebody made on purpose, to see if a test notices | 65. The tests noticed 40 at first, and 64 after adding more. The last one makes no difference |

## What went wrong on the way

- **A harmless library looked damaged,** and got 40 points for it. It wasn't the library: ICE read a format from 2003 in the wrong way.
- **ffmpeg looks packed, but it isn't.** It has tables that look random, and for some reason, Windows may run them and write to them. The maximum for each kind of sign is there for cases like this.
- **Measuring took too long.** At first, ICE read every program a second time to see how random it is. Now it only looks at the parts that matter for a sign, and only at pieces of the large ones.

## What it can't do yet

- **Nobody has measured yet how much malware it finds.** The points come from what is rare in harmless programs. With numbers from real malware, they would be better.
- Look into the code of .NET programs. A lot of malware is written for .NET, and for now, ICE only sees whether it looks random.
- Look into installers, or unpack anything
- Notice that a program says it's from Microsoft when it isn't
