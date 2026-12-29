#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Works out the numbers for the learned model, from the descriptions in EMBER2024.

EMBER2024 describes millions of programs that people have uploaded to VirusTotal, and half of them
are malware. There are only descriptions in it and no programs, so nobody has to touch malware for
this. See https://huggingface.co/datasets/joyce8/EMBER2024 and https://arxiv.org/abs/2506.05074.

    python model/train/read_ember.py numbers

It downloads 22 GB, one file after the other, and works out about 3.4 million programs.
"""

import argparse
import hashlib
import io
import multiprocessing
import os
import time
import urllib.request
import zipfile

import numpy
import orjson

import properties

ADDRESS = ("https://huggingface.co/datasets/joyce8/EMBER2024/resolve/"
           "3d23efef7c0f0b702c5024400cfff4c3744a3832/")
FILES = {
    # Malware that no scanner on VirusTotal had found at first
    "challenge": "dd215997b10596e4397d2b305d54afe9678e91e3051918262f0172b36e40baf1",
    "Win64_test": "52a5a05c1bfa5bb021bb8b44c2e0afcf8983dfa1c6c0a9d76db393e5c682ce10",
    "Win32_test": "c05f6562dee3ace4195087be918eb00181e33bc31464c671fb5ba00c9dd5dfdb",
    "Win64_train": "7b050100ce7bd87149bbfca442de3e02d4bf97d51251566caec2581eebe799fd",
    "Win32_train": "6cf9dea847960115f65d405d38b6b09d38c87225c8288dafedf00fed2512b1d4",
}


def download(name, sha256):
    """Gives the path of the file, and makes sure that it's the one from above."""
    path = name + ".zip"
    checksum = hashlib.sha256()
    with urllib.request.urlopen(ADDRESS + path) as answer, open(path, "wb") as file:
        while block := answer.read(1 << 20):
            checksum.update(block)
            file.write(block)
    if checksum.hexdigest() != sha256:
        raise ValueError(f"{path} isn't the file that it should be: {checksum.hexdigest()}")
    return path


def read_week(job):
    """There is a file for every week, with a description on each line."""
    path, week = job
    numbers, names, packed, labels, weeks, families = [], [], [], [], [], []
    with zipfile.ZipFile(path) as archive, archive.open(week) as file:
        for line in io.BufferedReader(file, 1 << 20):
            program = orjson.loads(line)
            # Nobody has checked these signatures, and they also count as something after the end.
            # Programs for .NET are too different for this model.
            is_signed = (program.get("authenticode") or {}).get("num_certs")
            if is_signed or properties.is_dotnet(program):
                continue
            row = properties.numbers_of(program)
            if row is None:
                continue
            functions, libraries = properties.names_of(program)
            numbers.append(list(row.values()))
            names.append([name in functions for name in properties.FUNCTIONS]
                         + [any(one.startswith(name) for one in libraries)
                            for name in properties.LIBRARIES])
            sections = program["section"].get("sections") or []
            packed.append(properties.is_packed(one["name"] or "" for one in sections))
            labels.append(program["label"])
            weeks.append(program["week_id"])
            families.append(program.get("family") or "")
    return (numpy.array(numbers, numpy.float64).astype(numpy.float32), numpy.array(names, bool),
            numpy.array(packed, bool), numpy.array(labels, bool), numpy.array(weeks, numpy.int16),
            numpy.array(families))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("out", help="a folder for the numbers")
    folder = parser.parse_args().out
    os.makedirs(folder, exist_ok=True)
    begin = time.time()
    for name, sha256 in FILES.items():
        path = download(name, sha256)
        with zipfile.ZipFile(path) as archive:
            weeks = sorted(one for one in archive.namelist() if one.endswith(".jsonl"))
        with multiprocessing.Pool() as pool:
            parts = pool.map(read_week, [(path, week) for week in weeks], chunksize=1)
        parts = [part for part in parts if len(part[0]) > 0]  # in some weeks, none of them fits
        os.remove(path)
        numbers, names, packed, labels, weeks, families = map(numpy.concatenate, zip(*parts))
        numpy.savez_compressed(os.path.join(folder, name + ".npz"), numbers=numbers, names=names,
                               is_packed=packed, is_malware=labels, week=weeks, family=families)
        print(f"{name}: {len(labels):,} programs, and {labels.sum():,} of them are malware, after "
              f"{time.time() - begin:.0f} seconds", flush=True)


if __name__ == "__main__":
    main()
