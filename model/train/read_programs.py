#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Works out the numbers for the learned model, for every program in some folders.

The model needs to know what the programs on a normal PC look like, so none of these may be
malware. ICE's own parser reads them, through program_dump.

    python model/train/read_programs.py --list before.txt C:/
    ... install some programs ...
    python model/train/read_programs.py --not-in before.txt --out new.npz program_dump.exe C:/
"""

import argparse
import concurrent.futures
import json
import os
import subprocess
import time

import numpy

import properties

# Looking into every file on the PC would take too long.
ENDINGS = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".pyd", ".node", ".drv", ".ax", ".com",
           ".tmp", ".bin", ".asi", ".xll"}


def find_files(places):
    todo = list(places)
    while todo:
        try:
            entries = list(os.scandir(todo.pop()))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink() or entry.is_junction():
                    continue
                if entry.is_dir():
                    todo.append(entry.path)
                elif os.path.splitext(entry.name)[1].lower() in ENDINGS:
                    yield entry.path, entry.stat().st_size
            except OSError:
                pass


def read(program_dump, paths):
    """Asks program_dump about some files, and leaves out everything that isn't a program."""
    answer = subprocess.run([program_dump], input="\n".join(paths) + "\n", encoding="utf-8",
                            stdout=subprocess.PIPE, check=True)
    programs = []
    for line in answer.stdout.splitlines():
        program = json.loads(line)
        if "numbers" in program and not program["is_dotnet"]:
            functions = set(program["functions"])
            programs.append((
                [program["numbers"][name] for name in properties.NUMBERS],
                [name in functions for name in properties.FUNCTIONS]
                + [any(one.startswith(name) for one in program["libraries"])
                   for name in properties.LIBRARIES],
                properties.is_packed(one[0] for one in program["sections"]),
                program["signature"][1] > 0,
                program["file"]))
    return programs


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("places", nargs="+", help="program_dump and then the folders")
    parser.add_argument("--list", metavar="FILE", help="only write down which files there are")
    parser.add_argument("--not-in", metavar="FILE", help="leave out the files on this list")
    parser.add_argument("--part", default="0/1", help="only every fourth file, for example: 0/4")
    parser.add_argument("--out", metavar="FILE", help="where the numbers go")
    options = parser.parse_args()
    begin = time.time()

    if options.list:
        with open(options.list, "w", encoding="utf-8") as file:
            file.writelines(path + "\n" for path, _ in find_files(options.places))
        return
    before = set()
    if options.not_in:
        with open(options.not_in, encoding="utf-8") as file:
            before = set(file.read().splitlines())

    program_dump, *places = options.places
    paths = {}  # many programs come with the same files, so each of them only counts once
    for path, size in find_files(places):
        if path not in before:
            paths.setdefault((os.path.basename(path).lower(), size), path)
    part, parts = map(int, options.part.split("/"))
    paths = sorted(paths.values())[part::parts]
    print(f"{len(paths):,} files after {time.time() - begin:.0f} seconds", flush=True)

    jobs = [paths[start:start + 100] for start in range(0, len(paths), 100)]
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        programs = [one for job in pool.map(lambda job: read(program_dump, job), jobs)
                    for one in job]
    numbers, names, packed, signed, files = zip(*programs)
    numpy.savez_compressed(options.out, numbers=numpy.array(numbers, numpy.float32),
                           names=numpy.array(names, bool), is_packed=numpy.array(packed),
                           is_signed=numpy.array(signed), path=numpy.array(files))
    print(f"{len(programs):,} programs after {time.time() - begin:.0f} seconds")


if __name__ == "__main__":
    main()
