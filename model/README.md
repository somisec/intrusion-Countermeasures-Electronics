# The learned model

ICE asks this model how much a program looks like malware. [docs/learned-model.md](../docs/learned-model.md) explains how it works, how much it finds and what it can't do. This page is for changing it or training it again.

| File | What it does |
| --- | --- |
| `programs.txt` | It's the model itself |
| `embed_model.cpp` | Checks the model and turns it into C++ code, as a part of every build |
| `learned_model.cpp` | Asks the model about a program |
| `train/read_ember.py` | Downloads EMBER2024 and works out the properties of the programs in there |
| `train/read_programs.py` | Does the same for the programs on a PC |
| `train/free-programs.txt` | The names of free programs on [Chocolatey](https://community.chocolatey.org/). A script installs them, so that the model gets to know them |
| `train/github-programs.txt` | The same for projects on GitHub. `get_github_programs.py` downloads and unpacks them, but never starts one |
| `train/test-free-programs.txt`, `train/test-github-programs.txt` | More of both. The model never learns these. They only show how often it's wrong about programs that it doesn't know |
| `train/small-programs/` | Small programs, and two scripts that build them with many compilers |
| `train/train.py` | Trains the model |
| `train/measure.py` | Writes the tables for docs/learned-model.md |
| `train/pyinstaller.txt` | How to recognise a program that is made with PyInstaller in EMBER2024. `find_pyinstaller.py` has written it |

## The format

The model is a text file, so that anybody can read it. This one is much smaller than the real one, but it's complete:

```text
warning_from 30000
number code_entropy 5.96 6.7 6.98
function WriteProcessMemory
library ws2_32.
tree 0.2:310 1.0:-52 =-840 =1210 =4025
extra_tree 2.0:12 =-35 =480
```

| Line | Meaning |
| --- | --- |
| `warning_from` | ICE warns from this result on. It's worth 100 points |
| `number` | A property that is a number, such as how random the code is, and the limits that the questions know |
| `function`, `library` | A property that is yes or no: does the program use something with this name? For a library, the start of the name is enough |
| `tree` | A decision tree. Every program ends up at one of its ends, and the number there counts |
| `extra_tree` | The same, but all of these together only count if their sum is above 0 |

The properties count from 0, in the order in which they are in the file. In a tree, `0.2:310` is a question about property 0, and `=-840` is an end.

So the first tree says: is the code at most as random as 6.98? That's limit number 2 of property 0, because the limits count from 0 too. If so, the next node is the way to go: does the program use `WriteProcessMemory`? No is -840, and yes is 1210. If the code is more random than 6.98, it's 4025.

The number behind the colon in a question is the average of everything that can follow. It doesn't change the result. ICE only needs it for the reasons: in the example, random code moves the average from 310 to 4025, so it speaks against the program.

## Train it again

1. Start it on GitHub: **Actions > train the model > Run workflow**. It takes a bit more than an hour, because it installs hundreds of free programs first, to see what is on a normal PC. If one of them breaks a part of the run, **Re-run failed jobs** is enough.
2. Download `model` at the bottom of that page, and put `programs.txt` into this folder. The page also shows the new tables for docs/learned-model.md.
3. Run the workflow **false alarms** on your branch.

A new model is never exactly the same as the one before, because the free programs change all the time. Nobody can see from the numbers alone if somebody has changed something in there. That's why the run writes the checksum of the model into its log, and whoever looks at the pull request should compare it:

```powershell
Get-FileHash model\programs.txt
```

The model in this folder is from [this run](https://github.com/somisec/intrusion-Countermeasures-Electronics/actions/runs/52410571667) on 29 December 2026.

## Add harmless programs

If ICE is wrong about a program that many people use, the model should get to know it. Add its name to one of the two lists, and train the model again. Only add programs that you know. A list from a search doesn't work: criminals put malware on GitHub too, and they buy stars for it. Then the model would learn that this malware is harmless.

Never take one from the two lists for the test, or from `tests/new-programs`. Otherwise, nobody knows anymore how often the model is wrong about programs that it doesn't know.

## Add a property

1. Add it to `engine/src/program_properties.cpp`.
2. Add it to `train/properties.py` in the same place. That one works it out from the descriptions in EMBER2024.
3. Is it hard to change for an attacker? Then add it to `HARD_TO_CHANGE` in `train/train.py`.
4. Check that both of them agree on real programs: `python tests/compare-with-pefile.py program_dump.exe C:\Windows\System32`.
5. Train the model again.

## Where the knowledge comes from

[EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024) describes millions of programs from VirusTotal. It's from Robert J. Joyce, Gideon Miller, Phil Roth, Richard Zak, Elliott Zaresky-Williams, Hyrum Anderson, Edward Raff and James Holt ([paper](https://arxiv.org/abs/2506.05074)), under the Apache License 2.0. Nothing of it is in this repository. The model only knows numbers such as those above.
