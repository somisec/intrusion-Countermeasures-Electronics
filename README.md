# ICE: Intrusion Countermeasures Electronics

A free, open-source antivirus for Windows 11, written in C++. The name comes from cyberpunk fiction such as Neuromancer and Cyberpunk 2077, where ICE guards computers against intruders.

**Status: version 0.2, after stage 3 of 5.** ICE can scan a folder and look inside ZIP files, find code from more than 1,800 malware families, warn about suspicious programs that nobody knows yet, move malware to quarantine and check new files in the background. It can also [check everything that starts with Windows](#what-starts-with-windows), and [scripts before they run](#scripts-before-they-run). Both come with version 0.3. It can't stop a file from being opened yet, and it doesn't see through packed malware. Keep Microsoft Defender turned on.

## Get it

Download the zip file from the newest [release](https://github.com/somisec/intrusion-Countermeasures-Electronics/releases) and unpack it. ICE doesn't need an installer. You use `ice.exe`, and it starts the other two programs when it needs them, so keep everything in one folder. `ice-worker.exe` looks into files, and `ice-watch.exe` works in the background. From version 0.3 on, there are also two libraries for [scripts](#scripts-before-they-run).

It isn't signed yet, and only few people have downloaded it before. So your browser, Windows or another antivirus may warn you about it. Under every release, GitHub shows the SHA-256 of the zip file. If yours has the same one, nobody has changed it on the way:

```powershell
Get-FileHash ice-0.2.0-windows-x64.zip
```

With Smart App Control turned on, Windows blocks ICE for now.

## Use it

```powershell
.\ice.exe scan C:\Users\me\Downloads
.\ice.exe hash C:\Windows\explorer.exe
```

Everything it needs is in the program, so you don't have to sign up anywhere or download anything else. ICE never connects to the internet.

Scanning only reads files. It never changes, moves or deletes anything, unless you add `--quarantine` and answer the question with yes. It uses the whole processor, but lets other programs go first. See [docs/speed.md](docs/speed.md) for how fast it is.

### The next scan is faster

ICE remembers which files were clean. The next scan only reads what is new or has changed since then, which is a small part of a PC. To read everything again, add `--all`:

```powershell
.\ice.exe scan C:\ --all
```

If a scan reads more than you expect, `--show-all` shows every file that it reads. After a complete scan, those are the new ones and the ones that have changed.

Putting back the date of a file doesn't fool ICE, because Windows also gives every change on a drive a number. ICE reads everything again on its own after 30 days, and when it gets an update or other rules. A new list of malware works right away, also for the files that ICE doesn't read again.

ICE only remembers files on drives that are built into the PC. A USB drive could have been changed on another PC without a trace, so ICE always reads all of it. The same goes for a single file that you ask about.

Windows always counts the changes on drive C:, but not on every other drive. If ICE tells you so, you can turn it on in a PowerShell window that you open as administrator. It works on drives with NTFS and needs 32 MB:

```powershell
fsutil usn createjournal m=33554432 a=4194304 D:
```

### What starts with Windows

Most malware wants to survive a restart, so it lets Windows start it. There are dozens of places for that. This shows everything in there that doesn't belong to Windows, and checks the files:

```powershell
.\ice.exe startup
```

```text
When you sign in:
  Discord                           Discord Inc.                      C:\Users\me\AppData\Local\Discord\Update.exe
  my backup                         (not signed)                      C:\Users\me\backup.ps1
```

If a command is scrambled, or runs something straight from the internet, ICE says so as well. It never changes anything there. [docs/startup.md](docs/startup.md) explains where it looks, what the warnings mean, and how to turn something off.

### Files that attack ICE

An antivirus reads every file, also those that somebody has made to attack it. So ICE looks into files in a sandbox. If a file ever takes over `ice-worker.exe`, it can't read or change your other files, use the internet or start a program. And if a file breaks it, ICE reports the file and goes on with the others.

[docs/sandbox.md](docs/sandbox.md) explains how that works, what it costs and what it doesn't solve.

### In the background

```powershell
.\ice.exe start
.\ice.exe stop
```

The first command lets ICE check every new or changed file in your own folder, such as `C:\Users\me`, from now on. It also starts when you sign in to Windows. The second command ends all of that.

While it runs, there is an ice cube next to the clock, maybe behind the little arrow. When ICE finds something, you get a message, and the ice cube gets a dot: red for malware, yellow for something suspicious. Click on it to see the files. ICE asks before it moves malware to quarantine. Texts with commands from attacks [can't run by themselves](#rules), so there is no message about those.

`start` takes the same options as a scan, and other folders if you want. This uses a [list of known malware](#lists-of-known-malware) and also watches a second drive:

```powershell
.\ice.exe start C:\Users\me D:\ --hashes full_sha256.txt
```

ICE checks a file about a second after its last change. So it can't stop somebody who opens the file right away, and it doesn't look at files that were there before. A scan does that. [docs/background.md](docs/background.md) explains how it works, how little memory it needs and what it misses.

### Scripts before they run

Many attacks don't bring a program. They give PowerShell a script that never touches the disk, so a scan can't find it. But Windows asks the antivirus before it runs a script. While ICE runs in the background, this lets Windows ask ICE as well:

```powershell
.\ice.exe scripts on
```

Windows asks for your permission first, because this is for the whole PC. If a script is malicious, it doesn't run, and you get a message. Click on it to see why, or to allow the script. If it's only suspicious, it runs, and ICE tells you.

This works for PowerShell, for JavaScript and Visual Basic, and for programs that are only in memory. It makes PowerShell a few milliseconds slower. `.\ice.exe scripts off` ends it again. [docs/scripts.md](docs/scripts.md) has a harmless script to try it, and explains what ICE blocks and what it misses.

### Next to Defender

Keep Microsoft Defender turned on. If it already blocks a file, ICE tells you so and leaves that file alone.

Defender also checks every file that ICE opens. That's why it keeps the processor busy during the first scan of a whole PC. If you want to work in the meantime, let ICE check fewer files at once:

```powershell
.\ice.exe scan C:\ --threads 4
```

The next scans open hardly any files, so Defender has nothing to do. [docs/speed.md](docs/speed.md) has the numbers.

### Quarantine

```powershell
.\ice.exe scan C:\Users\me\Downloads --hashes my-list.txt --quarantine
.\ice.exe quarantine
.\ice.exe quarantine restore 1
```

The first command asks before it moves what it finds. The second shows what is in quarantine, and the third puts file number 1 back.

A file in quarantine can't run, because its contents are scrambled. ICE only removes the original after it has read the copy back and checked it. Files in the Windows folder always stay where they are for now, because a mistake there could break Windows.

### See it find something

This makes a harmless file, puts its hash on your own list and scans for it:

```powershell
mkdir C:\ice-test
Set-Content C:\ice-test\fake-virus.txt "pretend this is a virus"
.\ice.exe hash C:\ice-test\fake-virus.txt | Set-Content C:\ice-test\my-list.txt
.\ice.exe scan C:\ice-test --hashes C:\ice-test\my-list.txt
```

And this shows it in the background. A few seconds after the copy, there should be a message:

```powershell
.\ice.exe start --hashes C:\ice-test\my-list.txt
Copy-Item C:\ice-test\fake-virus.txt $HOME\Downloads
```

ICE also finds it in a ZIP file:

```powershell
Compress-Archive C:\ice-test\fake-virus.txt C:\ice-test\fake-virus.zip
.\ice.exe scan C:\ice-test --hashes C:\ice-test\my-list.txt
```

### Rules

A hash only recognises an exact copy of a file. Rules look for patterns inside it, so they can also find a new version of the same malware. ICE comes with more than 1,800 of them, and they are always on:

- **Malware families.** Each of these rules knows pieces of code from one family, such as the password stealer Lumma, the spy tool Remcos or the ransomware LockBit. They come from [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) and [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules), who share them with everybody. [third_party/families](third_party/families/README.md) has the details.
- **Attacks in scripts,** such as PHP code that runs whatever somebody sends to a web page, or a PowerShell script that reads passwords. Most of these rules also look at [scripts before they run](#scripts-before-they-run).

A rule calls a file malicious or suspicious. Suspicious means that ICE isn't sure, and it never moves those files.

A write-up about hacking has the same commands in it as an attack, but it can't run. So a scan only says how many of these texts there are. Add `--show-texts` to see them. Scripts, and documents that can have macros in them, always get a line of their own.

Much of today's malware is packed: its real code is squeezed or encrypted, and only comes out when it runs. The rules can't see that code. [docs/stage-2.md](docs/stage-2.md) shows how easy that is. That's why ICE also looks at [how a program is built](#suspicious-programs).

You can add rules of your own:

```powershell
.\ice.exe scan C:\Users\me\Downloads --rules my-rules.yar
```

They are written in the YARA language, which most security tools understand. ICE runs them with [YARA-X](https://virustotal.github.io/yara-x/), so regular expressions work too. [rules/README.md](rules/README.md) shows how to write one, and what ICE leaves out on purpose.

Rules look at files of any size, from the first byte to the last. Attackers like to add hundreds of megabytes to a file, because many scanners give up on it then.

There is one exception: the disks of virtual machines from VirtualBox, VMware and QEMU, if they are over 64 MB. Whatever is on them can only run inside the machine, and the disk of Kali Linux is full of tools for attacks. ICE still compares their hash, and says at the end how many there were.

### Names that lie

Everybody can give a program the name of a picture. So ICE looks at the first bytes of a file, and they tell what it really is:

```powershell
.\ice.exe type holiday.jpg
```

A scan reports a program as suspicious if its name hides that it is one:

- `holiday.jpg` is a program and not a picture. A double-click doesn't start it, but other malware can.
- `invoice.pdf.exe` looks like `invoice.pdf`, because Windows normally doesn't show the last part.
- An invisible character turns a part of the name around. Then `photo_[...]gpj.exe` looks like `photo_exe.jpg`.
- `invoice.pdf.lnk` is a shortcut, and Windows never shows that. If it opens a document, all is well. But a shortcut can also [run any command](docs/startup.md#shortcuts).

### Inside ZIP files

Malware often comes in a ZIP file. ICE checks every file in there like one on the disk, and also looks into ZIP files in ZIP files. It unpacks them in memory, so nothing gets out of the archive:

```text
suspicious: C:\Users\me\Downloads\invoice.zip
    in more.zip > invoice.pdf.exe: rule: Windows normally hides the end of its name, .exe, so it looks like a document. But opening it runs a program (misleading_name)
```

Many other files are ZIP files as well, such as new Office documents, Java programs, apps for Android and packages for Python. The name of the file doesn't matter.

- **Zip bombs.** Somebody can make a small file that unpacks to more than any disk can hold. ICE stops long before that, and calls it suspicious.
- **Passwords.** ICE can't look into a file with a password. The scan says how many archives that were, and `--show-errors` shows which ones.
- **Quarantine.** ICE can't take a single file out of an archive, so it moves the whole archive.
- **Other archives,** such as RAR and 7z. ICE only checks those from the outside for now.

`ice inspect` lists what is in an archive. [docs/zip-files.md](docs/zip-files.md) explains how it works, and what people do to hide something from a scanner.

### Suspicious programs

No rule knows malware that is brand new. So ICE also looks at how a program is built and what it's able to do. It has learned from 1.8 million programs what malware looks like there, and gives points for it. From 100 on, a scan warns you and says why:

```text
suspicious: C:\Users\me\Downloads\setup.exe
    score: 113 points, because its real code seems to be hidden, and it isn't built like most programs. ICE warns from 100 on
        +43: how random its parts are (.data: 7.88 of 8): a part of its code looks random, a part that it can change looks random
        +35: how it's put together (3 sections, and it starts in .data): it can change its own code
        +21: the functions that it uses (VirtualProtect)
        +20: how large its parts are (1080 KB in the file, and 3184 KB in memory)
        -6: how somebody has built it (linker 2.41, for Windows 5.2)
```

In a test with 1.1 million files from VirusTotal, ICE warned about 65% of the malware, and about one in 13,500 harmless files. It works without the internet, and no file leaves your PC.

A warning is no proof. Among 629 free programs that ICE had never seen, it was wrong about two. So it never moves these files, and you can [tell it](#when-a-list-or-a-rule-is-wrong) that you know one. And careful malware looks like a normal program, so it gets past the score. [docs/score.md](docs/score.md) explains where the points come from, and [docs/learned-model.md](docs/learned-model.md) how ICE has learned this and what it can't do.

This shows the score of any program, who has signed it and what is inside:

```powershell
.\ice.exe inspect C:\Users\me\Downloads\setup.exe
```

Add `--functions` to see the names of all functions that it uses. [docs/inside-programs.md](docs/inside-programs.md) explains what the rest means.

### Lists of known malware

You don't need a list, but you can add one. It finds exact copies of malware, also of the kinds that no rule knows. A list is a text file with one SHA-256 per line. Lines that start with `#` are skipped.

[MalwareBazaar](https://bazaar.abuse.ch/export/) has a free one with about a million hashes of real malware:

1. Sign in at [auth.abuse.ch](https://auth.abuse.ch/) and create an Auth-Key. It works like a password, so don't share it.
2. Download the list and unpack it. `curl` and `tar` come with Windows. Put your own key in the address:

   ```powershell
   curl.exe -fLo sha256_full.txt.zip https://mb-api.abuse.ch/v2/files/exports/YOUR-KEY/sha256_full.txt.zip
   tar -xf sha256_full.txt.zip
   ```

   If one of them shows an error, the list isn't complete. Check your key and try again, but not too often: every account can download the full list [about four times a day](https://abusech-docs.spamhaus.com/changelog), and broken downloads count too. Error 429 means you have to wait until midnight UTC.

3. Give the list to ICE:

   ```powershell
   .\ice.exe scan C:\Users\me\Downloads --hashes full_sha256.txt
   ```

The list only contains hashes, so it's safe to have on your PC. The samples on the same website are real malware, so don't download those.

Don't add the list to this repository, because its [terms](https://abuse.ch/terms-of-use/) don't allow copies without permission.

### When a list or a rule is wrong

Attackers also use harmless programs, so those end up on lists too. And a rule can find its pattern in a file that does no harm. ICE recognises the files of Windows itself by Microsoft's signature and ignores them. If it reports another file that you know, check it before you trust it:

1. Who has signed it? `.\ice.exe inspect <file>` tells you, and whether the signature is genuine. Many harmless programs have none, so that alone says little.
2. What do others say? Print the hash with `.\ice.exe hash <file>` and look it up on MalwareBazaar or VirusTotal. The file itself stays on your PC.
3. If you are sure that it's harmless, tell ICE:

   ```powershell
   .\ice.exe trust "C:\Program Files\Git\mingw64\bin\xz.exe"
   ```

ICE trusts exactly these contents. If the file changes, ICE checks it again. Add `--show-ignored` to a scan to see every file that ICE left out, and why.

This trusts every file in a folder as it is now:

```powershell
Get-ChildItem C:\Users\me\my-tools -Recurse -File | ForEach-Object { .\ice.exe trust $_.FullName }
```

A folder itself can't be trusted, because malware could hide in it later.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Everything was read, and nothing was found |
| 1 | Something went wrong, for example the folder doesn't exist |
| 2 | The command was typed wrong |
| 3 | Something malicious or suspicious was found |
| 4 | Nothing was found, but ICE couldn't read some files, or couldn't look into all of an archive. For `startup`, it can also mean that Windows only shows the rest to administrators |

## Build it

1. Install [Visual Studio](https://visualstudio.microsoft.com/) 2022 or 2026 with the **Desktop development with C++** workload. The free Community edition is enough. It includes CMake and vcpkg.

2. Install [Rust](https://rustup.rs/), which YARA-X is written in. Or leave YARA-X out by adding `-D ICE_YARA_X=OFF` to the first command below. ICE then runs the rules with its own engine, which knows less of the YARA language.

3. Open **Developer PowerShell for VS** from the Start menu, go to this folder and run:

   ```powershell
   cmake --preset windows
   cmake --build --preset windows-debug
   ctest --preset windows-debug
   ```

   The first run takes several minutes, because it also builds YARA-X and the test library.

4. Try it. Both commands should print the same hash, one in lowercase and one in capitals:

   ```powershell
   .\build\windows\apps\cli\Debug\ice.exe hash C:\Windows\explorer.exe
   (Get-FileHash C:\Windows\explorer.exe).Hash
   ```

If CMake says it can't find `/scripts/buildsystems/vcpkg.cmake`, the window is a normal PowerShell and not the Developer PowerShell. If it can't find Rust, open a new window after installing it. If the linker can't open `ice-watch.exe` or `ice-worker.exe`, ICE still runs in the background. Stop it with `.\ice.exe stop`.

## What is where

| Folder | Contents |
| --- | --- |
| `engine` | The scan engine. It has no Windows code, so it also builds on Linux |
| `platform` | Everything that talks to Windows |
| `apps/cli` | `ice`, the command-line tool |
| `apps/watch` | `ice-watch`, the program in the background |
| `apps/worker` | `ice-worker`, which looks into files in a [sandbox](docs/sandbox.md) |
| `apps/amsi` | `ice-amsi.dll`, which Windows asks before it runs a [script](docs/scripts.md) |
| `apps/common` | What `ice` and `ice-watch` share |
| `rules` | The [rules](rules/README.md) that come with ICE |
| `model` | What ICE has [learned](model/README.md) about malware, and how to train it again |
| `tests` | Automated tests |
| `fuzz` | Throws random data at the parsers, to find crashes |
| `third_party` | From other projects: [YARA-X](https://virustotal.github.io/yara-x/), which runs the rules, and the [rules for malware families](third_party/families/README.md) |
| `docs` | [Stage 1](docs/stage-1.md), [stage 2](docs/stage-2.md), [stage 3](docs/stage-3.md), [what starts with Windows](docs/startup.md), [in the background](docs/background.md), [scripts](docs/scripts.md), [sandbox](docs/sandbox.md), [inside programs](docs/inside-programs.md), [ZIP files](docs/zip-files.md), [score](docs/score.md), [learned model](docs/learned-model.md), [threat model](docs/threat-model.md), [test VM guide](docs/test-vm.md) and [speed](docs/speed.md) |

GitHub Actions builds and tests every push. Each run keeps the finished programs under **Artifacts**.

To make a release, set the new version in `CMakeLists.txt` and `vcpkg.json`, write its text in `docs/releases`, and start the **release** workflow under **Actions**. It makes a draft that you check and publish by hand.

## Security

If you find a way to attack ICE, please [report it privately](SECURITY.md).

## Licence

ICE's own code is under the GNU General Public License, version 3 or later. See [LICENSE](LICENSE).

`ice-worker.exe` also contains YARA-X, the Rust libraries it needs, and the rules for malware families. Their licences are in `third-party-licences.txt`, next to the programs. The one for Malpedia's rules only [fits](https://www.gnu.org/licenses/license-list.html#ccbysa) to version 3 of the GPL, so the finished programs are under version 3 and not a later one.

The learned model wouldn't be possible without [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024). [model/README.md](model/README.md#where-the-knowledge-comes-from) says who made it.
