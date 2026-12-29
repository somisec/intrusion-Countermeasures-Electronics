#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Measures how good the learned model is, and writes the tables for docs/learned-model.md.

    python model/train/measure.py --numbers numbers --programs *.npz --unknown unknown/*.npz

It uses the programs from the last twelve weeks of EMBER2024, which the model has never seen, and
asks the model in model/programs.txt in the same way as ICE does.
"""

import argparse
import collections
import glob
import os
import re

import numpy

import properties
from model_file import Model
from train import load

HERE = os.path.dirname(os.path.abspath(__file__))

# See score.cpp. A packed program needs more for a warning.
POINTS_IF_PACKED = -50


def column(data, name):
    return data["numbers"][:, properties.NUMBERS.index(name)]


def points_of(model, data):
    """Gives what ICE shows to the user, if nobody has signed the program."""
    results = model.ask(model.steps_of(data["numbers"], data["names"]))
    points = numpy.trunc(100 * results / model.warning_from)
    is_packed = data["is_packed"] | properties.made_with_pyinstaller(data["numbers"])
    return points + numpy.where(is_packed, POINTS_IF_PACKED, 0)


def weights_of(families):
    """If every family counts the same, a large one can't hide what is wrong with the others."""
    _, family, sizes = numpy.unique(families, return_inverse=True, return_counts=True)
    return 1 / sizes[family]


def show_kinds(data, points):
    can_start, is_64_bit = column(data, "can_start") == 1, column(data, "is_64_bit") == 1
    print("| | Malware with a warning | Harmless files with a warning |\n| --- | --- | --- |")
    for title, mask in (("32-bit programs", can_start & ~is_64_bit),
                        ("64-bit programs", can_start & is_64_bit),
                        ("Libraries and drivers", ~can_start),
                        ("All of them", numpy.ones(len(points), bool))):
        malware, harmless = (points[mask & (data["is_malware"] == one)] for one in (True, False))
        print(f"| {title} | {(malware >= 100).mean():.1%} of {len(malware):,} "
              f"| {(harmless >= 100).mean():.3%} of {len(harmless):,} |")


def show_families(data, points):
    malware = data["is_malware"]
    found, families = points[malware] >= 100, data["family"][malware]
    named = families != ""
    average = numpy.average(found[named], weights=weights_of(families[named]))
    print(f"\nIf every family counts the same, it's {average:.1%}. The 60 largest ones:")
    names, sizes = numpy.unique(families[named], return_counts=True)
    print(", ".join(f"{name} {found[families == name].mean():.0%}"
                    for name in names[numpy.argsort(-sizes)][:60]))


def show_hardest(points):
    print(f"\nIt warns about {(points >= 100).mean():.1%} of {len(points):,} malicious files that no "
          "scanner on VirusTotal had found at first.")


def show_highest(programs, points):
    print("The highest ones:", *(f"{points[i]:.0f} {programs['path'][i]}"
                                 for i in numpy.argsort(-points)[:20]), sep="\n  ")


def show_unknown(model, paths, learned):
    """Nobody has trained the model with these programs. Many of them come with files that other
    programs have too, such as Qt, so this only counts what the model really hasn't seen."""
    learned = {row.tobytes() for row in learned["numbers"]}
    lists = collections.defaultdict(list)
    for path in sorted(paths):
        lists[re.sub(r"-\d+\.npz$", "", os.path.basename(path))].append(path)
    parts = []
    print("\n| Harmless files without a signature that it hasn't seen | Programs | With a warning "
          "| Libraries | With a warning |\n| --- | --- | --- | --- | --- |")
    for name, files in lists.items():
        data = load(files)
        mask = numpy.array([row.tobytes() not in learned for row in data["numbers"]])
        data = {key: values[mask & ~data["is_signed"]] for key, values in data.items()}
        points, can_start = points_of(model, data), column(data, "can_start") == 1
        print(f"| {name} | {can_start.sum():,} | {(points[can_start] >= 100).sum()} "
              f"| {(~can_start).sum():,} | {(points[~can_start] >= 100).sum()} |")
        parts.append((data, points))
    show_highest({"path": numpy.concatenate([data["path"] for data, _ in parts])},
                 numpy.concatenate([points for _, points in parts]))


def show_learned(programs, points):
    can_start = column(programs, "can_start") == 1
    print("\n| What it has learned as harmless | Files | With a warning |\n| --- | --- | --- |")
    for title, mask in (("Programs without a signature", can_start & ~programs["is_signed"]),
                        ("Libraries and drivers without one", ~can_start & ~programs["is_signed"]),
                        ("Files with a signature that ICE has to check", programs["is_signed"])):
        print(f"| {title} | {mask.sum():,} | {(points[mask] >= 100).sum()} |")
    show_highest(programs, points)


# What somebody can change with a hex editor, without breaking the program.
IN_THE_HEADERS = """
    is_for_terminal list_of_debug_info linker windows subsystem own_version tools newest_tool
    headers_start headers_size code_in_headers data_in_headers zeros_in_headers stack has_checksum
    cannot_move uses_all_memory has_random_place cannot_run_data guards_jumps
    knows_terminal_servers
""".split()


class Tricks:
    """Simple ways to make malware look like a harmless program. `other` is a real harmless one,
    and the attacker copies something from it."""

    @staticmethod
    def add_functions(data, other):
        data["names"] |= other["names"]
        for name in ("functions", "functions_by_number", "libraries", "list_of_imports"):
            column(data, name)[:] += column(other, name)

    @staticmethod
    def add_five_megabytes_at_the_end(data, _):
        for name in ("overlay_size", "file_size"):
            column(data, name)[:] += 5e6
        column(data, "overlay_entropy")[:] = 0

    @staticmethod
    def add_an_icon_and_a_version(data, other):
        is_missing = column(data, "list_of_resources") == 0
        for name in ("list_of_resources", "resources_size", "resources_entropy"):
            column(data, name)[is_missing] = column(other, name)
        for name in ("file_size", "memory_size", "size_of_sections", "size_without_code"):
            column(data, name)[is_missing] += column(other, "resources_size")
        column(data, "sections")[is_missing] += 1

    @staticmethod
    def change_the_headers(data, other):
        for name in IN_THE_HEADERS:
            column(data, name)[:] = column(other, name)

    @staticmethod
    def do_all_of_this(data, other):
        Tricks.add_functions(data, other)
        Tricks.add_five_megabytes_at_the_end(data, other)
        Tricks.add_an_icon_and_a_version(data, other)
        Tricks.change_the_headers(data, other)


def show_tricks(model, data, points):
    can_start = column(data, "can_start") == 1
    dice = numpy.random.default_rng(1)
    pick = lambda data, places: {name: data[name][places] for name in ("numbers", "names",
                                                                       "is_packed")}
    found = numpy.flatnonzero(data["is_malware"] & can_start & (points >= 100))
    found = pick(data, dice.permutation(found)[:20_000])
    harmless = numpy.flatnonzero(~data["is_malware"] & can_start & (points < 0))

    print("\n| Trick | Warnings that are left |\n| --- | --- |")
    for name in (one for one in vars(Tricks) if not one.startswith("_")):
        lowest = numpy.full(len(found["names"]), numpy.inf)
        for is_64_bit in (0, 1):
            same = column(found, "is_64_bit") == is_64_bit
            others = harmless[column(data, "is_64_bit")[harmless] == is_64_bit]
            for other in dice.choice(others, 20, replace=False):
                changed = pick(found, same)
                getattr(Tricks, name)(changed, pick(data, [other]))
                lowest[same] = numpy.minimum(lowest[same], points_of(model, changed))
        print(f"| {name.replace('_', ' ').capitalize()} | {(lowest >= 100).mean():.0%} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--numbers", required=True, help="the folder from read_ember.py")
    parser.add_argument("--programs", required=True, nargs="+", help="the ones from the training")
    parser.add_argument("--unknown", required=True, nargs="+", help="the ones that weren't in it")
    parser.add_argument("--model", default=os.path.join(HERE, "..", "programs.txt"))
    options = parser.parse_args()

    model = Model.read(options.model)
    data = load(glob.glob(os.path.join(options.numbers, "*_test.npz")))
    points = points_of(model, data)
    show_kinds(data, points)
    show_families(data, points)
    show_hardest(points_of(model, load([os.path.join(options.numbers, "challenge.npz")])))
    programs = load(options.programs)
    show_unknown(model, options.unknown, programs)
    show_learned(programs, points_of(model, programs))
    show_tricks(model, data, points)


if __name__ == "__main__":
    main()
