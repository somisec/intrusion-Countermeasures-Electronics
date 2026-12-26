# SPDX-License-Identifier: GPL-3.0-or-later
"""Collects the licences of everything from other people that is part of ice.exe: the Rust
libraries, and the rules for malware families.

Every release needs this text next to the program, because the licences ask for it:

    python third_party/yara-x/licences.py third-party-licences.txt

The script stops with an error if a library has a licence that isn't listed here. So a
new one gets noticed before it is released: not every licence fits ICE's GPL-3.0.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
FAMILIES = HERE.parent / "families"

# All of these can be used together with the GPL-3.0.
FITTING = {
    "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-3-Clause", "MIT",
    "Unicode-3.0", "Unlicense", "Zlib",
}

# Some libraries come without a text. Others from the same project have it.
SAME_PROJECT = [
    ("yara-x", None),  # the file LICENSE in this folder
    ("cranelift-", "cranelift-codegen"),
    ("pulley-", "cranelift-codegen"),
    ("wasmtime-", "cranelift-codegen"),
    ("wasm-encoder", "wasmprinter"),
    ("wasmparser", "wasmprinter"),
]

MIT = """The MIT License (MIT)

Copyright (c) {owner}

Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify,
merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice shall be included in all copies
or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE
OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""


def libraries():
    """Gives every library that ends up in the program, but not the tools that are only
    needed to build it."""
    output = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version=1",
         "--filter-platform=x86_64-pc-windows-msvc"],
        cwd=HERE, stdout=subprocess.PIPE, check=True,
    ).stdout
    data = json.loads(output)
    packages = {package["id"]: package for package in data["packages"]}
    needs = {node["id"]: node["deps"] for node in data["resolve"]["nodes"]}

    found = {}
    waiting = [data["resolve"]["root"]]
    while waiting:
        this = waiting.pop()
        if this in found or any("proc-macro" in t["kind"] for t in packages[this]["targets"]):
            continue
        found[this] = packages[this]
        for need in needs[this]:
            if any(kind["kind"] is None for kind in need["dep_kinds"]):
                waiting.append(need["pkg"])
    del found[data["resolve"]["root"]]  # only connects YARA-X to ICE
    return sorted(found.values(), key=lambda package: (package["name"], package["version"]))


def licence_files(package):
    folder = Path(package["manifest_path"]).parent
    return sorted(
        path for path in folder.iterdir()
        if re.match(r"(un)?licen[cs]e|copying|copyright|notice", path.name, re.IGNORECASE)
        and path.is_file()
    )


def texts(package, everything):
    """Gives the texts of the licences of a library."""
    # "MIT OR Apache-2.0" means that ICE can choose. "/" is an old way to write OR.
    choices = re.split(r"\s*/\s*|\s+OR\s+", package["license"].strip("()"))
    for part in re.split(r"[()]|\s*/\s*|\s+OR\s+|\s+AND\s+", package["license"]):
        if part.strip() and part.strip() not in FITTING:
            sys.exit(f"{package['name']}: check first whether {part} fits the GPL-3.0")

    files = licence_files(package)
    if not files:
        for start, name in SAME_PROJECT:
            if package["name"].startswith(start):
                files = [HERE / "LICENSE"] if name is None else licence_files(
                    next(other for other in everything if other["name"] == name))
                break
    if not files and "MIT" in choices:
        owner = ", ".join(package["authors"]) or f"the authors of {package['name']}"
        return [MIT.format(owner=owner)]
    if not files:
        sys.exit(f"{package['name']}: there is no text for {package['license']}")
    if "MIT" in choices and " AND " not in package["license"]:
        files = [file for file in files if "MIT" in file.name.upper()] or files
    return [file.read_text(encoding="utf-8").strip() + "\n" for file in files]


def family_rules():
    """Gives what the files with rules say about themselves, and the text of the MIT licence for
    one of them."""
    for file in sorted(FAMILIES.glob("*.yar")):
        about = []
        for line in file.read_text(encoding="utf-8").splitlines()[2:]:
            if not line.startswith("//"):
                break
            about.append(line[3:])
        text = "\n".join(about)
        licence = FAMILIES / f"LICENSE-{file.stem}.txt"
        if licence.exists():
            text += "\n\n" + licence.read_text(encoding="utf-8").strip()
        elif "Licence: CC BY-SA 4.0, https://" not in text:
            sys.exit(f"{file.name} doesn't say what its licence is")
        yield f"Rules for malware families, {file.name}", text


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    everything = libraries()
    users = {}  # which libraries have the same text
    for package in everything:
        for text in texts(package, everything):
            users.setdefault(text, []).append(f"{package['name']} {package['version']}")
    rust = "Rust's standard library"
    users.setdefault(MIT.format(owner="The Rust Project Contributors"), []).append(rust)

    lines = ["ice.exe and ice-watch.exe contain rules for malware families from two other projects,",
             "YARA-X, and the Rust libraries that YARA-X needs. These are their licences. ICE itself",
             "uses the GNU General Public License, see LICENSE."]
    parts = list(family_rules())
    parts += [(", ".join(names), text)
              for text, names in sorted(users.items(), key=lambda item: item[1][0].lower())]
    for title, text in parts:
        lines += ["", "=" * 80, title, "=" * 80, "", text.rstrip()]
    Path(sys.argv[1]).write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
