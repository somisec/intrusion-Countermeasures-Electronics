#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Downloads free programs from GitHub, so that the learned model gets to know them.

    python model/train/get_github_programs.py model/train/github-programs.txt downloads

For every project on the list, it gets the newest version and unpacks it. It never starts anything
of it. It needs gh, 7z, innoextract and msiextract.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import urllib.request

PROGRAMS = re.compile(r"\.(exe|msi|zip|7z)$", re.I)
FOR_WINDOWS = re.compile(r"win|\.exe$|\.msi$|x64|x86|64.?bit|32.?bit|portable|mingw|msvc", re.I)
FOR_OTHERS = re.compile(r"linux|ubuntu|debian|mac|osx|darwin|apple|android|ios|arm|aarch|bsd|musl"
                        r"|wasm|web|source|src|symbol|pdb|debug|sdk|-dev\b|vita|switch|3ds|psp", re.I)
MOST_BYTES = 120_000_000


def newest_versions(projects):
    """Gives the files of the newest version for each project. This only asks GitHub once for all
    of them, because it doesn't answer too many questions in an hour."""
    questions = []
    for number, project in enumerate(projects):
        owner, name = map(json.dumps, project.split("/"))
        questions.append(f"p{number}: repository(owner: {owner}, name: {name}) {{ latestRelease {{ "
                         "releaseAssets(first: 60) { nodes { name size downloadUrl } } } }")
    # If a project is gone, there is an error, and still an answer for all the others.
    answer = subprocess.run(["gh", "api", "graphql", "-f", f"query={{ {' '.join(questions)} }}"],
                            stdout=subprocess.PIPE, encoding="utf-8")
    found = json.loads(answer.stdout)["data"]
    return [((found[f"p{number}"] or {}).get("latestRelease") or {})
            .get("releaseAssets", {}).get("nodes", []) for number in range(len(projects))]


def choose(files):
    """Gives up to two files for Windows. Small ones come first, because the large ones are
    mostly the same with everything included."""
    files = [file for file in sorted(files, key=lambda file: file["size"])
             if PROGRAMS.search(file["name"]) and not FOR_OTHERS.search(file["name"])
             and file["size"] <= MOST_BYTES]
    return ([file for file in files if FOR_WINDOWS.search(file["name"])] or files)[:2]


def works(*command):
    try:
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=300).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def unpack(path, depth=0):
    """Unpacks an archive or an installer into a folder next to it."""
    folder = path + ".unpacked"
    ending = os.path.splitext(path)[1].lower()
    os.makedirs(folder, exist_ok=True)
    if ending == ".msi":
        works("msiextract", "-C", folder, path)
    elif ending == ".exe":  # an installer, or just the program
        if not works("innoextract", "-s", "-d", folder, path):
            works("7z", "x", "-y", "-tNsis", "-o" + folder, path)
    else:
        works("7z", "x", "-y", "-o" + folder, path)
    if depth < 2:
        for place, _, files in list(os.walk(folder)):
            for file in files:
                if PROGRAMS.search(file):
                    unpack(os.path.join(place, file), depth + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("projects", help="a file with one project per line, such as cli/cli")
    parser.add_argument("out", help="a folder for the downloads")
    parser.add_argument("--part", default="0/1", help="only every eighth project, for example: 0/8")
    options = parser.parse_args()
    part, parts = map(int, options.part.split("/"))
    with open(options.projects, encoding="utf-8") as file:
        projects = file.read().split()[part::parts]

    for project, files in zip(projects, newest_versions(projects)):
        folder = os.path.join(options.out, project.replace("/", "__"))
        os.makedirs(folder, exist_ok=True)
        for file in choose(files):
            path = os.path.join(folder, os.path.basename(file["name"]))
            try:
                with urllib.request.urlopen(file["downloadUrl"], timeout=60) as answer:
                    with open(path, "wb") as out:
                        shutil.copyfileobj(answer, out)
            except OSError as error:
                print(f"{project}: {error}", flush=True)
                continue
            unpack(path)
            print(f"{project}: {file['name']}", flush=True)


if __name__ == "__main__":
    main()
