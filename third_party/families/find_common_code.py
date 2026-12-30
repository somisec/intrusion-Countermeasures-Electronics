# SPDX-License-Identifier: GPL-3.0-or-later
"""Finds pieces of code in Malpedia's rules that harmless programs have as well:

    pip install yara-x
    python third_party/families/find_common_code.py signator-rules "C:/Program Files" downloads

It looks at every Windows program in these folders, also in ZIP files, and adds what it finds to
common-code.txt. After that, import.py leaves these pieces out. So there must not be any malware in
the folders.
"""

import collections
import hashlib
import importlib
import multiprocessing
import os
import re
import sys
import zipfile
from pathlib import Path

import yara_x

sys.path.insert(0, str(Path(__file__).parent))
import_rules = importlib.import_module("import")

# Many harmless programs have one or two of these short pieces by chance, and that doesn't matter. But
# if one of them has several pieces of the same rule, they come from a library that both use.
ENOUGH_PIECES = 3

PROGRAM = re.compile(r"\.(exe|dll|sys|ocx|node|pyd|cpl|scr|com|efi|ax|drv|xll|so|bpl)$|^[^.]+$", re.I)
ARCHIVE = re.compile(r"\.(zip|whl|nupkg|jar|vsix|egg|aar|xpi)$", re.I)
LARGEST_FILE = 300_000_000

scanner = None


def start_worker(pieces):
    global scanner
    compiler = yara_x.Compiler()
    compiler.add_source("\n".join(f"rule piece_{number} {{ strings: $a = {{ {piece} }} condition: $a }}"
                                  for number, piece in enumerate(pieces)))
    scanner = yara_x.Scanner(compiler.build())


def scan(data):
    """Gives the hash of a program and the pieces of code in it. None if it isn't a program."""
    if not data.startswith(b"MZ"):
        return None
    return hashlib.sha256(data).digest(), [int(rule.identifier.removeprefix("piece_"))
                                           for rule in scanner.scan(data).matching_rules]


def look_into(path):
    """Does this for a program, or for every program in an archive."""
    programs = []
    try:
        if ARCHIVE.search(path):
            with zipfile.ZipFile(path) as archive:
                for file in archive.infolist():
                    if (PROGRAM.search(os.path.basename(file.filename))
                            and file.file_size <= LARGEST_FILE):
                        programs.append(scan(archive.read(file)))
        else:
            programs.append(scan(Path(path).read_bytes()))
    except (OSError, NotImplementedError, RuntimeError, zipfile.BadZipFile):
        pass  # it's in use, damaged, or it needs a password
    return [program for program in programs if program]


def files_in(folders):
    """Every program and every archive, but not the same name and size twice."""
    seen = set()
    for folder in folders:
        for place, _, names in os.walk(folder):
            for name in names:
                path = os.path.join(place, name)
                try:
                    size = os.path.getsize(path)
                except OSError:
                    continue
                if (name.lower(), size) in seen or not (ARCHIVE.search(name) or (
                        PROGRAM.search(name) and size <= LARGEST_FILE)):
                    continue
                seen.add((name.lower(), size))
                yield path


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: python find_common_code.py <signator-rules> <folder>...")
    rules_with = collections.defaultdict(set)  # for every piece of code
    for path in Path(sys.argv[1], "rules").glob("win.*.yar"):
        rule = import_rules.Rule(path)
        for piece in rule.pieces():
            rules_with[piece].add(rule.name)
    pieces = sorted(rules_with)

    seen = set()
    common = set()
    with multiprocessing.Pool(initializer=start_worker, initargs=(pieces,)) as pool:
        for programs in pool.imap_unordered(look_into, files_in(sys.argv[2:])):
            for hash_, numbers in programs:
                if hash_ in seen:
                    continue
                seen.add(hash_)
                found = {pieces[number] for number in numbers}
                in_rule = collections.Counter(rule for piece in found for rule in rules_with[piece])
                common |= {piece for piece in found
                           if any(in_rule[rule] >= ENOUGH_PIECES for rule in rules_with[piece])}

    known = import_rules.read_common_code()
    import_rules.write_common_code(known | common)
    print(f"{len(common)} of {len(pieces)} pieces of code are common in these {len(seen)} programs, and "
          f"{len(common - known)} of those are new on the list")


if __name__ == "__main__":
    main()
