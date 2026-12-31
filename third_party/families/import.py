# SPDX-License-Identifier: GPL-3.0-or-later
"""Brings public rules for malware families into ICE. README.md explains where they come
from. To get the newest ones:

    git clone --depth 1 https://github.com/malpedia/signator-rules
    git clone --depth 1 https://github.com/reversinglabs/reversinglabs-yara-rules
    python third_party/families/import.py signator-rules reversinglabs-yara-rules

This writes malpedia.yar and reversinglabs.yar again. It stops if a rule looks different
from all the others, because then somebody should have a look at it first.
"""

import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent

# Pieces of code that harmless programs have as well, see find_common_code.py.
COMMON_CODE = HERE / "common-code.txt"

# Comments, and texts in quotes, which can have something in them that looks like one.
COMMENT = re.compile(r'"(?:[^"\\\n]|\\.)*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
RULE = re.compile(
    r"^rule\s+(\w+)[^{]*\{\s*meta:(.*?)\bstrings:(.*?)\bcondition:(.*?)\n\}", re.DOTALL | re.MULTILINE)
STRING = re.compile(r'(\$\w+)\s*=\s*(?:\{([^{}]*)\}|("(?:[^"\\\n]|\\.)*"(?:\s+(?:wide|ascii))*))')
HEX_PART = re.compile(r"[0-9A-Fa-f?]{2}|\[[0-9]+(?:-[0-9]+)?\]|[(|)]")

HEADER = """// Made by third_party/families/import.py. Don't change this file by hand.
//
// Source:  {source}
//          commit {commit} from {date}
// Author:  {author}
// Licence: {licence}
// Changes: {changes}
"""


class Rule:
    def __init__(self, path):
        text = path.read_text(encoding="utf-8")
        text = COMMENT.sub(lambda m: m[0] if m[0].startswith('"') else " ", text)
        found = RULE.findall(text)
        if len(found) != 1:
            sys.exit(f"{path} has {len(found)} rules instead of one")
        self.path = path
        self.name, meta, strings, condition = found[0]
        self.meta = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', meta))
        self.strings = [(name, bytes_ or None, text_) for name, bytes_, text_ in STRING.findall(strings)]
        self.condition = " ".join(condition.split())
        if STRING.sub("", strings).strip():
            sys.exit(f"{path}: can't read all of its strings")
        self.needs_module = re.search(r"^\s*import\b", text, re.MULTILINE) is not None

    def pieces(self):
        """The pieces of code that it looks for, without blanks."""
        return ["".join(bytes_.split()).upper() for _, bytes_, _ in self.strings]

    def write(self, output, description, verdict):
        output.write(f"\nrule {self.name} {{\n    meta:\n"
                     f'        description = "{description}"\n        ice_verdict = "{verdict}"\n'
                     f"    strings:\n")
        for name, bytes_, text in self.strings:
            output.write(f"        {name} = " + (text or wrap(bytes_, self.path)) + "\n")
        output.write(f"    condition:\n        {self.condition}\n}}\n")


def wrap(bytes_, path):
    """Writes hex bytes without spaces, and with a new line where it gets too long."""
    parts = HEX_PART.findall(bytes_)
    if "".join(parts) != "".join(bytes_.split()):
        sys.exit(f"{path}: can't read {bytes_[:60]}")
    lines, line = [], ""
    for part in parts:
        if len(line) + len(part) > 88:
            lines.append(line)
            line = ""
        line += part.upper()
    lines.append(line)
    if len(lines) == 1:
        return f"{{ {lines[0]} }}"
    return "{\n" + "".join(f"            {line}\n" for line in lines) + "        }"


def read_common_code():
    lines = COMMON_CODE.read_text(encoding="utf-8").splitlines()
    return {line for line in lines if not line.startswith("#")}


def write_common_code(pieces):
    COMMON_CODE.write_text(
        "# Pieces of code from Malpedia's rules that harmless programs have as well. import.py leaves\n"
        "# them out, and find_common_code.py looks for them. Licence: CC BY-SA 4.0, like the rules.\n"
        + "".join(f"{piece}\n" for piece in sorted(pieces)), encoding="utf-8", newline="\n")


def one_piece_is_enough(pieces, needed):
    """Whether one of these pieces of code already contains enough of the others."""
    patterns = [re.compile(piece.replace("?", ".")) for piece in pieces]
    return any(
        sum(any(pattern.match(piece, i) for i in range(0, len(piece), 2)) for pattern in patterns)
        >= needed
        for piece in pieces)


def git(folder, *words):
    return subprocess.run(["git", "-C", folder, *words], stdout=subprocess.PIPE, check=True,
                          encoding="utf-8").stdout.strip()


def header(folder, **values):
    return HEADER.format(commit=git(folder, "rev-parse", "HEAD"),
                         date=git(folder, "log", "-1", "--format=%cs"), **values)


def import_malpedia(folder, output):
    output.write(header(
        folder,
        source="https://github.com/malpedia/signator-rules",
        author="Felix Bilstein, with yara-signator and data from Malpedia (Fraunhofer FKIE)",
        licence="CC BY-SA 4.0, https://creativecommons.org/licenses/by-sa/4.0/",
        changes="new descriptions, no comments, no limit for the size of a file, and without the "
                "code that harmless programs have as well"))
    common_code = read_common_code()
    count = left_out = 0
    for path in sorted(Path(folder, "rules").glob("win.*.yar")):
        rule = Rule(path)
        condition = re.fullmatch(r"(\d+) of them and filesize < \d+", rule.condition)
        link = rule.meta["malpedia_reference"]
        family = re.fullmatch(r"https://malpedia\.caad\.fkie\.fraunhofer\.de/details/win\.(\w+)", link)
        if not condition or not family or rule.meta["malpedia_license"] != "CC BY-SA 4.0":
            sys.exit(f"{path} isn't like the others")
        needed = int(condition[1])
        # Most malware has some code from libraries in it, and harmless programs use those too.
        rule.strings = [string for string, piece in zip(rule.strings, rule.pieces())
                        if piece not in common_code]
        if len(rule.strings) < needed:
            left_out += 1
            continue
        if one_piece_is_enough(rule.pieces(), needed):
            print(f"left out {rule.name}: a single piece of code would be enough")
            continue
        if needed != 7:
            sys.exit(f"{path} isn't like the others")
        # An attacker only has to add enough useless bytes to a file to get around the limit.
        rule.condition = "7 of them"
        name = " ".join(word[0].upper() + word[1:] for word in family[1].split("_") if word)
        rule.write(output, f"code from the malware {name}, see {link}", "suspicious")
        count += 1
    print(f"left out {left_out} rules that would mostly look for code from harmless programs")
    print(f"{count} rules from Malpedia")


def import_reversinglabs(folder, output):
    output.write(header(
        folder,
        source="https://github.com/reversinglabs/reversinglabs-yara-rules",
        author="ReversingLabs",
        licence="MIT, see LICENSE-reversinglabs.txt",
        changes="new descriptions, no comments, and $program at 0 instead of uint16(0) == 0x5A4D"))
    count = 0
    for path in sorted(Path(folder, "yara").glob("*/*.yara")):
        # Rules for stolen certificates need the module "pe", ads aren't malware, and ICE
        # protects Windows.
        if path.parent.name in ("certificate", "pua") or path.name.startswith("Linux."):
            continue
        rule = Rule(path)
        if rule.needs_module:
            print(f"left out {rule.name}: it needs a module that reads the inside of files")
            continue
        what = re.fullmatch(r"Yara rule that detects (.+)\.", rule.meta["description"])
        start = "uint16(0) == 0x5A4D and "
        if not what or not rule.condition.startswith(start) or "uint" in rule.condition[len(start):]:
            sys.exit(f"{path} isn't like the others")
        # uint16(0) doesn't work in files over 64 MB, see rules/README.md.
        rule.strings.insert(0, ("$program", None, '"MZ"'))
        rule.condition = "$program at 0 and " + rule.condition[len(start):]
        rule.write(output, f"code from the {what[1]}", "malicious")
        count += 1
    print(f"{count} rules from ReversingLabs")


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: python import.py <signator-rules> <reversinglabs-yara-rules>")
    with open(HERE / "malpedia.yar", "w", encoding="utf-8", newline="\n") as output:
        import_malpedia(sys.argv[1], output)
    with open(HERE / "reversinglabs.yar", "w", encoding="utf-8", newline="\n") as output:
        import_reversinglabs(sys.argv[2], output)


if __name__ == "__main__":
    main()
