# Rules for malware families

These rules know pieces of code from more than 1,800 malware families, such as Lumma, Remcos, AsyncRAT and LockBit. They are part of `ice.exe` and `ice-watch.exe`, so nobody has to sign up anywhere or download a list.

ICE's authors didn't write them. They come from two projects that share their rules with everybody:

| File | Where it comes from | What it finds | Licence |
| --- | --- | --- | --- |
| `malpedia.yar` | Felix Bilstein makes it with [YARA-Signator](https://github.com/fxb-cocacoding/yara-signator) from the samples in [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/), a library of malware at Fraunhofer FKIE. The [originals](https://github.com/malpedia/signator-rules) | 1,672 families of every kind | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| `reversinglabs.yar` | [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules), a security company | 271 families, most of them ransomware | [MIT](LICENSE-reversinglabs.txt) |

## How ICE uses them

A rule from Malpedia has about ten short pieces of machine code from one family, and seven of them have to be in a file. A computer picked those pieces, so ICE calls the file suspicious and doesn't offer to move it. The analysts at ReversingLabs write theirs by hand, and [aim](https://github.com/reversinglabs/reversinglabs-yara-rules#readme) for no false alarms at all. If one of those matches, ICE calls the file malicious.

The rules only run on files that start like a Windows program. On everything else they would find nothing, and a scan would take six times as long. See [speed](../../docs/speed.md).

Compiling so many rules takes two seconds and 150 MB. That happens once, when somebody builds ICE. `ice.exe` has the finished rules in it, and loads them when it comes to the first program.

## What `import.py` changes

- Every rule gets a description for normal people, and a verdict.
- Malpedia's rules had a limit for the size of a file. An attacker only has to add useless bytes to get over it, so the limit is gone.
- `$program at 0` takes the place of `uint16(0) == 0x5A4D`, because that doesn't work in [files over 64 MB](../../rules/README.md#files-over-64-mb).

It leaves out:

- four rules from Malpedia, because a single piece of code would be enough for them
- two more that found harmless files: `libintl-8.dll` from Git, and `ucrtbased.dll` from Visual Studio
- fifteen rules from ReversingLabs that need the module `pe`, which has to wait for the sandbox in stage 3
- rules for Linux, for adware and for stolen certificates

## Get the newest rules

```powershell
git clone --depth 1 https://github.com/malpedia/signator-rules
git clone --depth 1 https://github.com/reversinglabs/reversinglabs-yara-rules
python third_party/families/import.py signator-rules reversinglabs-yara-rules
```

The script stops if a rule looks different from all the others. Look at the changes before you commit them, as with everything that comes from somebody else. After that:

1. Build ICE and run its tests. Every rule has to find a file that is made of its own pieces of code.
2. Start the workflow **false alarms** under **Actions**. It lets ICE scan about 50,000 different programs on GitHub's Windows machine, and none of them is malware. If a rule reports one, put it on the list `FALSE_ALARMS` in `import.py` and import the rules again.

## The licences

ICE uses the GPL-3.0. The MIT licence fits to that. Creative Commons has [declared](https://creativecommons.org/2015/10/08/cc-by-sa-4-0-now-one-way-compatible-with-gplv3/) that work under CC BY-SA 4.0 may become part of a program under the GPL-3.0. `malpedia.yar` itself stays under CC BY-SA 4.0, so everybody can take it from here under the terms of its author.
