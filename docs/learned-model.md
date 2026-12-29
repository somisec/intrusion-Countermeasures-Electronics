# The learned model

Most malware shows nothing that is clearly wrong. It's only a bit unusual, in twenty ways at once, and nobody can write that down as a rule. So a computer has compared 1.8 million programs, and half of them were malware. What it has learned is a part of ICE now.

It's no chatbot and nothing that guesses words. It's [a text file](../model/programs.txt) with 600 decision trees, and ICE asks them about every program. That takes 0.04 milliseconds. It works without the internet, and no file ever leaves the PC.

## How much it finds

**77% of the malware without a signature, with a wrong warning for one in 7,000 harmless files.** Before, ICE only counted [suspicious signs](score.md#the-signs). It found 41% of the same malware like that, with more than twice as many wrong warnings.

| | Malware with a warning | Harmless files with a warning |
| --- | --- | --- |
| 32-bit programs | 79.4% of 305,358 | 0.032% of 37,870 |
| 64-bit programs | 74.8% of 107,452 | 0.069% of 14,524 |
| Libraries and drivers | 55.2% of 29,014 | 0.005% of 156,648 |
| **All of them** | **76.7%** of 441,824 | **0.014%** of 209,042 |

These programs are from the last twelve weeks of [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024) ([paper](https://arxiv.org/abs/2506.05074)), from September to December 2024. The model has only learned from the year before that, so it has never seen any of them. Only the limit for a warning comes from here: one in 2,000 of the harmless programs may be above it, before the points for packers and signatures. EMBER2024 describes programs that people have uploaded to VirusTotal. There are no files in it, so nobody had to touch malware for this.

It depends on the malware:

| ICE warns about | Family |
| --- | --- |
| Nearly all | Glupteba (100%), Mimikatz (99%), Virlock (98%), Amadey (97%), RedLine (95%), Stealc (95%), TrickBot (93%), Stop (92%), Expiro (91%) |
| Most | Sality (90%), Neshta (89%), PlugX (89%), XMRig (89%), CryptBot (80%), Blackmoon (79%), Lumma (76%), Ramnit (64%), Zeus (64%) |
| Some | Bedep (52%), Cobalt Strike (50%), Emotet (31%) |
| Hardly any | Floxif (15%), Ekstak (10%) |

- A few families have a huge number of copies. **If every family counts the same, it's 44%.**
- There are 1,992 files in EMBER2024 that belong here and that no scanner on VirusTotal had found at first. ICE warns about **0.8%** of them.
- The model gets older. In an experiment, one had stopped learning half a year before the test. It found 78% instead of 82%, with twice as many wrong warnings.

## On a normal PC

People upload a program to VirusTotal if they don't trust it. So the more important question is what happens with the programs that they really use. The model has never seen these files, and nobody has signed them:

| Harmless files from | Programs | With a warning | Libraries | With a warning |
| --- | --- | --- | --- | --- |
| [233 free programs](../model/train/test-free-programs.txt) on Chocolatey | 749 | 0 | 3,502 | 0 |
| [162 well-known projects](../model/train/test-github-programs.txt) on GitHub | 568 | 0 | 1,753 | 0 |
| 234 random projects on GitHub | 487 | 2 | 797 | 0 |

**That's two wrong warnings for 629 free programs.** With the signs from before, there were none. It's the price for finding so much more, and that's why ICE only warns and never moves such a file. If you know the program, [`ice trust`](../README.md#when-a-list-or-a-rule-is-wrong) ends it.

Both of them are made with PyInstaller, which packs a script in Python into a program. ICE can't look into those yet. There are 28 such programs in this test, so it was wrong about every 14th.

Windows itself and the most popular programs aren't in this table, because the model knows them. Among 69,000 of those files, there is no warning.

## How it decides

Every tree asks a few questions, one after the other. The answers lead to a number, for example like this:

```text
Is the code more random than 6.98?
 |-- no:  does the program use WriteProcessMemory?
 |         |-- no:  -0.1
 |         `-- yes: +0.15
 `-- yes: +0.5
```

A number above 0 means that most programs that ended up there were malware. The real trees have up to 64 ends. ICE adds up the numbers from all of them, and turns the sum into points. 100 points are the limit for a warning.

The questions are about 121 properties. They only say how a program is made, and not what is written in it:

| Topic | Such as |
| --- | --- |
| How random its parts are | The code, the data, the pictures, and what comes after the end |
| The functions that it uses | How many there are, and whether the 55 names that matter most are among them |
| How it's put together | How many sections there are, what they are allowed to do and where the program starts |
| How large its parts are | Also how much they grow in memory |
| How somebody has built it | The versions of the tools, and which protections are turned on |

The computer found out on its own which names matter. It had more than 600 of them, and kept the ones that helped most.

## Why it warns

A model that only says "87%" is no help. Whoever gets a warning wants to know what is wrong. So ICE follows the way through every tree: each answer changes the average of what can still come, and that's the share of the topic that the question was about. Together, the shares of the five topics are always exactly the points of the model.

This is a harmless program. Somebody has packed it with UPX and then given its parts other names, so ICE doesn't notice that it was UPX:

```text
+43: how random its parts are (.data: 7.88 of 8): a part of its code looks random, a part that it can change looks random
+35: how it's put together (3 sections, and it starts in .data): it can change its own code
+21: the functions that it uses (VirtualProtect)
+20: how large its parts are (1080 KB in the file, and 3184 KB in memory)
 -6: how somebody has built it (linker 2.41, for Windows 5.2)
```

After the colon are the [signs](score.md#the-signs) that belong to this topic, if there are any. They explain what the topic means here, but they don't give points of their own anymore.

## What it has learned from

| Programs | How many |
| --- | --- |
| EMBER2024: malware | 886,867 |
| EMBER2024: harmless programs | 827,422 |
| Windows Server 2025, and the tools on GitHub's machine | 23,333 |
| [560 free programs](../model/train/free-programs.txt) from Chocolatey | 34,752 |
| [568 well-known projects](../model/train/github-programs.txt) on GitHub | 9,238 |
| [Small programs](../model/train/small-programs) that a script has just built, with many compilers | 1,770 |

The programs from the last four rows count ten times as much as the ones from VirusTotal, or three times if somebody has signed them. They are what a normal PC looks like. [Below](#what-went-wrong-on-the-way) is what happened without them.

Programs for .NET aren't in there, because they are built in a different way. A model for them found only half of the malware, and it warned about too many harmless tools. ICE still [counts signs](score.md#programs-for-net) for those.

## What an attacker can do

Everybody can read this model, also somebody who writes malware. They can change a program until ICE likes it. That's true for every scanner, because an attacker can just try it out. So the question is how much work it takes.

The simple way is to add something: a few functions that nobody calls, an icon, a version, or some megabytes at the end. With a model that was free to learn whatever it wanted, only 40% of the warnings were left after that. So this one has two halves:

- **The first half only asks for what is hard to change,** such as how random the code is. And whatever somebody adds can never speak for the program there.
- **The second half may ask for everything.** But if it speaks for a program, ICE doesn't listen to it.

For this table, somebody copies something from 20 harmless programs into the malware, and takes the best result:

| What somebody does | Warnings that are left |
| --- | --- |
| Adds functions that the program doesn't need | 79% |
| Adds five megabytes of zeros at the end | 97% |
| Adds an icon and a version | 99% |
| Changes everything in the headers that Windows doesn't care about | 77% |
| All of this together | 78% |

And this is how it went with a harmless program that was made to look like malware:

| What somebody does with it | Points |
| --- | --- |
| Packs it with UPX | 63 |
| Gives the packed parts normal names, so that ICE doesn't know the packer | 113 |
| Then takes away the unusual rights too | 117 |
| Or fills the packed part up with zeros, so that it isn't so random anymore | 129 |
| **Does all of that at the same time** | **64** |
| Hides the real sections behind 60, 500 or 2,100 empty ones | 161 to 175 |

The signs from before already missed the third and the fourth row. It takes more work to get past ICE now, but it's possible, as the row in bold shows. And somebody who writes a program from the beginning, in the way of a normal one, gets no warning either.

## What it can't do

- **Prove anything.** It says that a program looks like malware, and it can be wrong.
- **See through a packer.** Many harmless tools are packed with UPX or made with PyInstaller, so those get 50 points less. ICE still warns about 62% of the malware from UPX and the like, but only about 44% of the malware from PyInstaller.
- **Know what a program does.** It only sees how the program is made. A new, careful program that deletes files looks like any other one.
- **Stay good forever.** EMBER2024 ends in December 2024, and malware changes.

## What went wrong on the way

- **The first model only knew VirusTotal.** It was good in every test, and then it warned about every fifth program that somebody had just built, for example with PyInstaller or Go. So the script [builds some itself](../model/train/small-programs).
- **That wasn't enough.** The next model had learned these small programs by heart. The same ones got a warning again after another version of the same compiler had built them. Now there are more than ten times as many, from many compilers.
- **One of them had never been there.** Visual Studio didn't accept the only small program with a window, and the script went on without it. Now it stops if there are too few.
- **It didn't trust Python.** PyInstaller puts the same small program in front of every script, and nearly everything that VirusTotal gets from it is malware. So six of the eight wrong warnings in one test were about harmless tools in Python. Now ICE recognises PyInstaller and treats it like UPX, and the model has seen more of these tools.
- **Empty sections hid the real ones.** ICE only looks at the first 2,048. With 2,100 empty ones in front, a packed program got fewer points than without them. Now, that alone gives [80 points](score.md#where-the-points-come-from).
- **The test wasn't fair at first.** About 25 of the programs that the model should have never seen came from both Chocolatey and GitHub, and it had learned the other copy. Now, the training itself leaves out every file that the model knows.

## Train it yourself

[model/README.md](../model/README.md) says how. It all runs on GitHub's machines, and it takes a bit more than an hour.
