# SPDX-License-Identifier: GPL-3.0-or-later
"""Compares ICE's reader for ZIP files with the one in Python.

Both unpack every ZIP file in some folders, and then they have to agree on all names, sizes and
checksums:

    python3 tests/compare-with-zipfile.py build/linux/tests/zip_dump /usr/share
"""
import argparse
import collections
import functools
import multiprocessing
import os
import random
import subprocess
import sys
import time
import zipfile
import zlib


def files_in(folders):
    for folder in folders:
        if os.path.isfile(folder):
            yield folder
        for where, _, names in os.walk(folder):
            for name in names:
                yield os.path.join(where, name)


def is_archive(path):
    try:
        return os.path.isfile(path) and not os.path.islink(path) and zipfile.is_zipfile(path)
    except OSError:
        return False


def read_with_python(path):
    """Gives a list of (result, name), the way zip_dump prints it."""
    result = []
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir() and info.file_size == 0:
                continue
            if info.flag_bits & 1:
                result.append(("needs-password", info.filename))
                continue
            if info.compress_type not in (0, 8, 9):
                result.append(("unknown-method", info.filename))
                continue
            if info.compress_type == 9:
                # Python can't unpack those, but the archive says what the checksum should be.
                result.append((f"{info.CRC:08x} {info.file_size}", info.filename))
                continue
            checksum = size = 0
            try:
                with archive.open(info) as file:
                    while block := file.read(1 << 20):
                        checksum = zlib.crc32(block, checksum)
                        size += len(block)
                result.append((f"{checksum:08x} {size}", info.filename))
            except (zipfile.BadZipFile, zlib.error, EOFError):
                result.append(("damaged", info.filename))
    return result


def read_with_ice(tool, path):
    output = subprocess.run([tool, path], capture_output=True, check=True).stdout
    lines = [line.rstrip("\r") for line in output.decode("utf-8", "replace").split("\n")]
    return [line for line in lines if line and not line.startswith("== ")]


def count_files(files):
    """Counts (result, name). Some archives have \\ in their names, and Python only changes that on
    Windows. ICE shows every name as it is. Neither of them has to list a folder."""
    names = ((result, name.replace("\\", "/")) for result, name in files)
    return collections.Counter((result, name) for result, name in names
                               if not (name.endswith("/") and result.endswith(" 0")))


def compare(tool, path):
    """Gives the path, what there is to count, and everything that somebody should look at."""
    counts = collections.Counter()
    problems = []
    if not is_archive(path):
        return path, counts, problems
    lines = read_with_ice(tool, path)
    try:
        expected = count_files(read_with_python(path))
    except Exception:  # Python gives up on many damaged files
        expected = None
    if not expected and lines == ["no-archive"]:
        # Python looks for four bytes near the end, and programs that can read archives have those too.
        counts["files that only look like an archive"] = 1
        return path, counts, problems
    counts["archives"] = 1
    found = []
    for line in lines:
        if line.startswith("not-listed "):
            counts["files that aren't on the list"] += 1
            problems.append(line)
        elif "\t" in line:
            result, name = line.split("\t", 1)
            if " > " not in name:
                found.append((result, name))
        else:
            counts[line] += 1
            problems.append(line)
    if expected is None:
        counts["archives that Python can't read"] = 1
        return path, counts, problems
    found = count_files(found)
    counts["files"] = expected.total()
    if found != expected:
        counts["archives with a difference"] = 1
        problems += [f"only ICE: {one}" for one in (found - expected)]
        problems += [f"only Python: {one}" for one in (expected - found)]
    return path, counts, problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool")
    parser.add_argument("folders", nargs="+")
    parser.add_argument("--show", type=int, default=20)
    parser.add_argument("--minutes", type=float, default=float("inf"), help="stop after this time")
    options = parser.parse_args()

    end = time.monotonic() + options.minutes * 60
    # In a new order, because then it has seen some of everything when the time is over.
    paths = list(files_in(options.folders))
    random.Random(1).shuffle(paths)
    counts = collections.Counter()
    shown = 0
    with multiprocessing.Pool() as pool:
        compare_one = functools.partial(compare, options.tool)
        for path, more, problems in pool.imap_unordered(compare_one, paths, 8):
            if time.monotonic() > end:
                break
            counts["places"] += 1
            counts.update(more)
            if problems and shown < options.show:
                shown += 1
                print(path)
                for problem in problems[:5]:
                    print("   ", problem[:200])
    print(f"Looked at {counts.pop('places', 0):,} of {len(paths):,} files")
    for name, count in counts.items():
        print(f"{name}: {count:,}")
    sys.exit(1 if counts["archives with a difference"] else 0)


if __name__ == "__main__":
    main()
