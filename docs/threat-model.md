# Threat model

What the antivirus protects, who attacks it and what it must never do. Update this page whenever a stage adds a new way in.

## What it protects

- The user's files, against malware that steals, encrypts or destroys them.
- The user's PC, against programs that were never meant to run on it.
- The user's privacy, also against the antivirus itself.

## Who attacks it

| Attacker | What they try | How the project answers |
| --- | --- | --- |
| Someone writing malware | Change a file until no check recognises it | Several kinds of checks, stages 1 to 4 |
| Someone sending a broken file on purpose | Crash the scanner, or take it over through a bug | Checks before every read, and fuzzing. Only `ice-worker.exe` looks into files, in a [sandbox](sandbox.md). If a file breaks it, that file is suspicious |
| | Make a small archive that unpacks to more than any disk can hold, or that needs years | [Limits](zip-files.md#limits) for everything that comes out of an archive. One that reaches them is suspicious |
| Someone hiding malware on the PC | Use odd names, very long paths or looping links to keep the scanner away | Open every path in its exact form, don't follow links, and show invisible characters in names |
| | Give a program the name of a document or a picture | Look at the first bytes of every file, and report a program that hides what it is |
| | Write headers that show the scanner something else than Windows | [Read a program](inside-programs.md) the way Windows does, and let Windows prove it in a test |
| | Put it into an archive, or into an archive in an archive. Or make one that shows the scanner other files than the user | [Look into ZIP files](zip-files.md), and at everything in there that any program could unpack |
| | Let Windows start it at every sign-in, in a place where nobody looks | [Look into dozens of places](startup.md#where-ice-looks) that malware uses, and check the files behind them |
| | Do without a file, and write everything into a command in the registry | Look at the [commands](startup.md#commands) as well, with the same rules as for files |
| | Write a command that makes ICE connect to another computer | ICE only looks for files on the drives of the PC, and says if there is something from elsewhere |
| | Give PowerShell a script that never touches the disk | Let Windows ask ICE [before it runs a script](scripts.md) |
| | Cut the words in a script into pieces, or scramble them | [Put them together](scripts.md#words-in-pieces) before the rules look at it |
| | Start with a little script that switches off the questions to the antivirus | Block exactly this script. What comes after it is invisible |
| | Send a shortcut that looks like a document, and runs a command | [Read it](startup.md#shortcuts), and report commands that hide what they do |
| | Put the signature of another company into a program, or make one with its name | Let Windows check every signature that could matter. A wrong one makes a program more suspicious |
| | Read the [learned model](learned-model.md), and change a program until it looks harmless | One half of the model only asks for what is hard to change, and nothing that somebody adds can speak for a program there. The other half can only speak against it |
| | Add hundreds of megabytes to a file, so that the scanner gives up on it | No size limit. If the rules need far too long for a file, it's suspicious |
| | Change a file that was clean, and put back its size and all of its dates | Compare the number that Windows gives to every change on a drive. Only an administrator could fake that one |
| Someone who shares a file with rules | Crash ICE, fill the memory or read other files with a rule | Limits on everything in a rule file, a time limit for every scanned file, no `include`, and a fuzzer that throws random rules at our own parser |
| Someone who gets into a library that ICE uses | Put a back door into the next version | The exact version and checksum of every library, no updates without a look at them, and only the parts that ICE needs |
| Someone who gets into a project that ICE takes rules from | Add a rule that finds harmless files, so that ICE reports them | The rules are in ICE's own repository, and only change when somebody imports new ones and looks at them. ICE never touches files in the Windows folder, and asks before it moves anything |
| Someone who can choose what the model learns from | Let it learn that some malware is harmless | One version of the dataset, with a checksum. Only well-known free programs, on a list that everybody can see. And a limit for every malware family |
| | Put pieces of their code into a harmless program, so that they count as [code that everybody uses](../third_party/families/README.md#code-that-everybody-uses), and the rule for the malware loses them | That list only changes when somebody imports new rules, and everybody can see which rules are gone |
| Someone who can put a file next to ICE | Plant a fake DLL, for example in the Downloads folder | Load DLLs only from Windows' own folder |
| Someone who uses files from Windows for an attack | Get Windows' own files on a list, so that ICE removes them | Check Microsoft's signature on every file that a list reports |
| A normal program on the same PC | Trick the service into moving or overwriting a file it shouldn't touch | Open a file once and keep the handle, and check who sends each request |
| | Put a library in the place of ICE's own one, to get into every PowerShell | That library is in a folder where only administrators can write |
| | Answer the questions about scripts in the place of ICE, for another user or from a sandbox | The library in PowerShell looks who is at the other end, before it says anything |
| Someone writing a script | Attack PowerShell through the library that ICE puts in there | The library never looks at the script. It only passes it on, and a fuzzer and memory checks had a go at what comes after it |
| Someone on the network | Send fake or outdated rules | Signed updates with a version number |
| Someone contributing code | Slip in a back door | Review of every change, automated tests, fixed versions of all tools |
| | Change a number in the model, so that it overlooks something. Nobody can see that | GitHub trains the model, and its checksum is in the log of that run. See [model/README.md](../model/README.md#train-it-again) |

## What it must never do

1. **Delete a file.** It moves files to quarantine, and every file can be restored. The original only goes away after the copy has been read back and checked.
2. **Lock up the PC.** If a scan crashes or takes too long, the file opens and the problem is logged. The same goes for a script.
3. **Call a file clean after a failed scan.** That is why `Verdict::error` exists.
4. **Send anything away without permission.** That includes files, file names and hashes.
5. **Look into a file outside of the sandbox.** ICE's other programs only open files, calculate hashes and make copies, with [two small exceptions](sandbox.md#what-it-doesnt-solve). If Windows can't start the sandbox, ICE stops. Commands from the registry aren't files, and ICE takes those apart itself, after the fuzzers had a go at that code.

## What it can't stop

- **Malware that already has administrator rights.** It can shut the service down. Windows only protects a service against that for members of the Microsoft Virus Initiative.
- **The first moment of a new file.** Until stage 5, the scanner sees a file just after it was written, so it can't stop someone from opening it right away. [In the background](background.md) lists what else it misses there.
- **Code that hides from the rules.** Rules only see what a file contains in plain text. They know a few tricks, such as the name of a function that is glued together from pieces. But code that is packed, encrypted or disguised in a new way gets past them. That goes for the rules for malware families too. [Stage 2](stage-2.md#the-attack-that-works) shows how little it takes. [The learned model](learned-model.md) warns about most programs that hide their code in a strange way. But it has no idea what the hidden code does, so malware that looks like a normal program gets past it.
- **Files with a password, and archives that aren't ZIP files.** Nobody can look into a file without its password, so ICE only says that it's there. That's why criminals send the password in the same e-mail. RAR, 7z and disk images hide everything from ICE for now. As soon as somebody unpacks the file, ICE can find it in the background.
- **Other names that lie.** ICE knows four tricks, such as `invoice.pdf.exe`. A program called `Invoice (PDF).exe` with the icon of a document fools people as well, and ICE says nothing about it.
- **What is on the disk of a virtual machine.** If a disk from VirtualBox, VMware or QEMU is over 64 MB, ICE only compares its hash, and says so. Somebody can make another file look like such a disk. But its name has to end in `.vdi`, `.sav`, `.vmdk` or `.qcow2` as well, so neither Windows nor a web server would run it.
- **A change that isn't on the disk yet.** A program can open a clean file and change it only in memory. Windows counts that change when the program closes the file. Until then, a scan can leave the file out as unchanged. `ice scan --all` reads it.
- **A file that has taken over the worker.** The sandbox protects the PC from it, but the worker can still say that a file is clean when it isn't. [The sandbox](sandbox.md#what-it-doesnt-solve) lists what else it can't solve.
- **Data hidden behind a file.** A Windows file can carry extra, invisible contents, called alternate data streams. A scan doesn't look at those yet. But if Windows starts something from there, or a shortcut does, ICE [reports it](startup.md#commands).
- **Some of the places where Windows starts something.** [What starts with Windows](startup.md#what-it-misses) lists them.
- **Some scripts.** ICE doesn't see those of other users, those before somebody signs in, and those of programs that don't ask, such as Python. [Scripts](scripts.md#what-it-misses) has the whole list.
- **Files that exist only in the cloud.** Reading one would download it, so a scan skips it and says how many it skipped.
- **Programs that run as the same user.** They can stop ICE in the background, answer the questions about scripts in its place, change or delete the files in quarantine and put themselves on the list of trusted or clean files, just like the user can. ICE forgets the list of clean files after 30 days, and `--all` doesn't use it. When the service comes, only the service may change all of that.
- **Changes to ICE itself, before it gets all rights.** ICE has no installer yet, so most people have it in a folder where every program may change it. If malware does that, and the user then lets `ice scripts on` change something for the whole PC, the malware has all rights as well. An installer will put ICE into a protected folder later.
- **Special permissions.** A restored file gets its contents, times and attributes back, and the note that it was downloaded. Special access rights are lost.
- **Attacks below Windows,** such as on firmware or hardware.

## What it trusts

- Windows itself, including its cryptography and signature checks.
- Genuine signatures from others, unless a rule or a list finds something. They take away 200 [points](score.md), so the score of such a program is hardly ever high enough for a warning.
- Files that Microsoft signed as a part of Windows. Drivers from other companies don't count, although Microsoft signs those too, because attackers have got a signature for their own drivers that way.
- The administrator of the PC.
- The files and scripts that the user trusts, as long as their contents don't change.
