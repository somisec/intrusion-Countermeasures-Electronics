# ICE: Intrusion Countermeasures Electronics

A free, open-source antivirus for Windows 11, written in C++. The name comes from cyberpunk fiction such as Neuromancer and Cyberpunk 2077, where ICE guards computers against intruders.

**Status: version 0.1 is out, and stage 2 is on its way.** ICE can scan a folder, recognise known malware by its hash, find suspicious code with rules and move malware to quarantine. It can't scan in real time yet, and it doesn't come with a list of known malware. Keep Microsoft Defender turned on.

## Get it

Download the zip file from the newest [release](https://github.com/somisec/intrusion-Countermeasures-Electronics/releases) and unpack it. ICE is a single file, `ice.exe`, and doesn't need an installer.

It isn't signed yet, so your browser or Windows may warn you about it. With Smart App Control turned on, Windows blocks it.

## Use it

```powershell
.\ice.exe scan C:\Users\me\Downloads
.\ice.exe hash C:\Windows\explorer.exe
```

Scanning only reads files. It never changes, moves or deletes anything, unless you add `--quarantine` and answer the question with yes. It uses the whole processor, but lets other programs go first. See [docs/speed.md](docs/speed.md) for how fast it is.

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

### Rules

A hash only recognises an exact copy of a file. Rules look for patterns inside it, such as PHP code that runs whatever somebody sends to a web page. ICE comes with its first rules, and they are always on.

A rule calls a file malicious or suspicious. Suspicious means that ICE isn't sure, and it never moves those files. A write-up about hacking, for example, can contain code from an attack without doing any harm.

You can add rules of your own:

```powershell
.\ice.exe scan C:\Users\me\Downloads --rules my-rules.yar
```

They are written in the YARA language, which most security tools understand. ICE runs them with [YARA-X](https://virustotal.github.io/yara-x/), so regular expressions work too. [rules/README.md](rules/README.md) shows how to write one, and what ICE leaves out on purpose.

Rules only look at files up to 64 MB. Larger ones are mostly films, backups and virtual disks. ICE still compares their hash, and says at the end how many there were.

### Lists of known malware

A list is a text file with one SHA-256 per line. Lines that start with `#` are skipped.

[MalwareBazaar](https://bazaar.abuse.ch/export/) has a free list with about a million hashes of real malware:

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

1. Does it have a valid signature? `Get-AuthenticodeSignature <file>` tells you in PowerShell. Many harmless programs have none, so that alone says little.
2. What do others say? Print the hash with `.\ice.exe hash <file>` and look it up on MalwareBazaar or VirusTotal. The file itself stays on your PC.
3. If you are sure that it's harmless, tell ICE:

   ```powershell
   .\ice.exe trust "C:\Program Files\Git\mingw64\bin\xz.exe"
   ```

ICE trusts exactly these contents. If the file changes, ICE checks it again. Add `--show-ignored` to a scan to see every file that ICE left out, and why.

Notes and write-ups about hacking contain code from real attacks, so rules find a lot in them. This trusts every file in a folder as it is now:

```powershell
Get-ChildItem C:\Users\me\write-ups -Recurse -File | ForEach-Object { .\ice.exe trust $_.FullName }
```

A folder itself can't be trusted, because malware could hide in it later.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Everything was read, and nothing was found |
| 1 | Something went wrong, for example the folder doesn't exist |
| 2 | The command was typed wrong |
| 3 | Something malicious or suspicious was found |
| 4 | Nothing was found, but some files couldn't be read |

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

If CMake says it can't find `/scripts/buildsystems/vcpkg.cmake`, the window is a normal PowerShell and not the Developer PowerShell. If it can't find Rust, open a new window after installing it.

## What is where

| Folder | Contents |
| --- | --- |
| `engine` | The scan engine. It has no Windows code, so it also builds on Linux |
| `platform` | Everything that talks to Windows |
| `apps/cli` | `ice`, the command-line tool |
| `rules` | The [rules](rules/README.md) that come with ICE |
| `tests` | Automated tests |
| `fuzz` | Throws random data at the parsers, to find crashes |
| `third_party` | [YARA-X](https://virustotal.github.io/yara-x/), which runs the rules |
| `docs` | [How stage 1 works](docs/stage-1.md), [threat model](docs/threat-model.md), [test VM guide](docs/test-vm.md) and [speed](docs/speed.md) |

GitHub Actions builds and tests every push. Each run keeps the finished `ice.exe` under **Artifacts**.

To make a release, set the new version in `CMakeLists.txt` and `vcpkg.json`, write its text in `docs/releases`, and start the **release** workflow under **Actions**. It makes a draft that you check and publish by hand.

## Licence

GNU General Public License, version 3 or later. See [LICENSE](LICENSE).

`ice.exe` also contains YARA-X and the Rust libraries it needs. Their licences are in `third-party-licences.txt`, next to the program.
