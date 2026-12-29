#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Finds out what the code of PyInstaller looks like, for every version of it.

    python model/train/find_pyinstaller.py build/linux/tests/program_dump

PyInstaller packs a program in Python, and puts the same small program in front of it every time.
This downloads all of those from PyPI, and writes what they look like into pyinstaller.txt.
"""

import argparse
import concurrent.futures
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

import properties

HERE = os.path.dirname(os.path.abspath(__file__))


def download(address):
    with urllib.request.urlopen(address, timeout=120) as answer:
        return answer.read()


def packages():
    """Gives the address of every package with something for Windows."""
    for files in json.loads(download("https://pypi.org/pypi/pyinstaller/json"))["releases"].values():
        for_windows = [file["url"] for file in files if re.search(r"-win(32|_amd64)\.whl$",
                                                                  file["filename"])]
        # Old versions only have one package for everybody.
        yield from for_windows or [file["url"] for file in files if file["packagetype"] == "sdist"]


def programs_in(address):
    data = io.BytesIO(download(address))
    if address.endswith((".whl", ".zip")):
        with zipfile.ZipFile(data) as archive:
            return [archive.read(name) for name in archive.namelist() if name.endswith(".exe")]
    with tarfile.open(fileobj=data) as archive:
        return [archive.extractfile(file).read() for file in archive if file.name.endswith(".exe")]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("program_dump")
    program_dump = parser.parse_args().program_dump

    found = set()
    with tempfile.TemporaryDirectory() as folder:
        paths = []
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            for programs in pool.map(programs_in, packages()):
                for program in programs:
                    paths.append(os.path.join(folder, f"{len(paths)}.exe"))
                    with open(paths[-1], "wb") as file:
                        file.write(program)
        answer = subprocess.run([program_dump], input="\n".join(paths) + "\n", encoding="utf-8",
                                stdout=subprocess.PIPE, check=True)
        for line in answer.stdout.splitlines():
            numbers = json.loads(line)["numbers"]
            found.add(tuple(numbers[name] for name in properties.PYINSTALLER_LOOKS_LIKE))
    with open(os.path.join(HERE, "pyinstaller.txt"), "w", encoding="utf-8", newline="\n") as file:
        print("# PyInstaller puts the same code into every program that it packs. These are all of its",
              "# versions: 64 bits or not, where they start, the size of the code, and the linker.",
              "# find_pyinstaller.py has written this file.", sep="\n", file=file)
        for is_64_bit, start_address, code_size, linker in sorted(found):
            print(is_64_bit, start_address, code_size, f"{linker:.2f}", file=file)
    print(f"{len(paths)} programs, and {len(found)} of them are different")


if __name__ == "__main__":
    main()
