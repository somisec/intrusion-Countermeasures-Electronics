#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Trains the learned model.

    python model/train/train.py --numbers numbers --programs *.npz --out model/programs.txt

The numbers come from read_ember.py, and the programs from read_programs.py.
"""

import argparse
import datetime
import glob
import os
import time

import lightgbm
import numpy

import properties
from model_file import Model, Tree

# Of a few families, there are tens of thousands of nearly the same programs.
MOST_PER_FAMILY = 3000

# The programs from normal PCs are few, but they are those that people really have. A wrong
# warning about one without a signature is the worst, because nothing can take it back.
WEIGHT_ON_PC = 10
WEIGHT_ON_PC_IF_SIGNED = 3

# So many harmless programs from VirusTotal may get a warning: one in 2,000.
WRONG_WARNINGS = 0.0005

# In the file, everything is a whole number. This one stands for 1.
ONE = 8192

MOST_LIMITS = 127
SETTINGS = {
    "objective": "binary",
    "num_leaves": 64,
    "learning_rate": 0.1,
    "min_data_in_leaf": 100,
    "lambda_l2": 5,
    "feature_fraction": 0.5,  # every tree only gets to know half of the properties
    "bagging_fraction": 0.7,  # and a part of the programs, so no two trees are the same
    "bagging_freq": 1,
    "seed": 1,
    "verbose": -1,
}
TREES = 300

# Anybody can read the model, and an attacker could change a program until it looks harmless. So
# the first half of the trees only asks for what takes real work to change.
HARD_TO_CHANGE = """
    can_start is_library is_driver is_64_bit
    code_entropy start_entropy data_entropy resources_entropy changing_entropy overlay_entropy
    random_code_size random_changing_size
    sections code_sections changing_sections empty_sections changing_code_size start_address
    starts_in_strange_place has_strange_name has_same_names memory_step
    list_of_imports list_of_resources list_of_exceptions list_of_settings list_of_delayed_imports
    memory_size code_size start_size resources_size overlay_size growth code_growth
""".split() + """
    BlockInput CreateToolhelp32Snapshot EnumSystemLocales GetClipboardData GetForegroundWindow
    GetTempPath GetThreadContext InternetOpen InternetOpenUrl NtDelayExecution PeekNamedPipe
    Process32Next RtlAdjustPrivilege SetThreadContext SHGetSpecialFolderPath URLDownloadToFile
    VirtualAlloc VirtualAllocEx WinExec WriteProcessMemory recv send
    cabinet. d3d imm32. msvbvm psapi. urlmon. wininet. wldap32. ws2_32.
""".split()

# It's easy to add something to a program. So more of these can never speak for it, and the same
# goes for the functions and libraries.
EASY_TO_ADD = """
    random_code_size random_changing_size
    sections code_sections changing_sections empty_sections changing_code_size
    starts_in_strange_place has_strange_name has_same_names
    list_of_imports list_of_resources list_of_exceptions list_of_settings list_of_delayed_imports
    memory_size code_size resources_size overlay_size
""".split()

ALL_NAMES = properties.FUNCTIONS + properties.LIBRARIES
PROPERTIES = properties.NUMBERS + ALL_NAMES


def load(paths):
    files = [numpy.load(path) for path in paths]
    return {name: numpy.concatenate([file[name] for file in files]) for name in files[0]}


def keep_most_of(families, is_malware):
    """Gives a mask that leaves out what is too much of the large families."""
    order = numpy.random.default_rng(1).permutation(len(families))
    _, family = numpy.unique(families, return_inverse=True)
    order = order[numpy.argsort(family[order], kind="stable")]  # one family after the other
    starts = numpy.flatnonzero(numpy.diff(family[order], prepend=-1))
    number_in_family = numpy.empty(len(order), int)
    number_in_family[order] = numpy.arange(len(order)) - numpy.repeat(
        starts, numpy.diff(numpy.append(starts, len(order))))
    has_family = families != ""
    return ~is_malware | ~has_family | (number_in_family < MOST_PER_FAMILY)


def choose_limits(values):
    """Splits a number into steps with about the same number of programs in each."""
    values, counts = numpy.unique(values.astype(float), return_counts=True)
    enough = 0 if len(values) <= MOST_LIMITS else counts.sum() / MOST_LIMITS
    limits = []
    programs = 0  # in this step
    for i in range(len(values) - 1):
        programs += counts[i]
        if programs >= enough or counts[i + 1] >= enough:
            limits.append(roundest_between(values[i], values[i + 1]))
            programs = 0
    return limits


def roundest_between(low, high):
    """Gives a number that is easy to read, and that lies between two others."""
    for digits in range(1, 17):
        number = float(f"{(low + high) / 2:.{digits}g}")
        if low <= number < high:
            return number
    return low


def fit(steps, is_malware, weights, start=None, constraints=None):
    """Trains one half of the trees. With `start`, they only learn what the others get wrong."""
    # Harmless programs and malware have the same weight. So 0 means that a program could be both.
    weights = numpy.where(is_malware, weights * weights[~is_malware].sum()
                          / weights[is_malware].sum(), weights)
    settings = dict(SETTINGS)
    if constraints:
        settings.update(monotone_constraints=constraints,
                        monotone_constraints_method="intermediate")
    data = lightgbm.Dataset(steps, is_malware, weight=weights, init_score=start)
    return lightgbm.train(settings, data, TREES)


def with_more_weight_on_mistakes(weights, results, is_malware):
    """Harmless programs that look a lot like malware count more in the second round. Only those
    can get a wrong warning later."""
    limit = numpy.quantile(results[~is_malware], 0.98)
    return numpy.where(~is_malware & (results > limit), 5 * weights, weights)


def train_both_halves(steps, is_malware, weights):
    """Gives two models: the one that is hard to fool, and the one for everything else."""
    columns = [PROPERTIES.index(name) for name in HARD_TO_CHANGE]
    constraints = [int(name in EASY_TO_ADD or name in ALL_NAMES) for name in HARD_TO_CHANGE]
    hard = steps[:, columns]

    first = fit(hard, is_malware, weights, constraints=constraints)
    results = first.predict(hard, raw_score=True)
    first = fit(hard, is_malware, with_more_weight_on_mistakes(weights, results, is_malware),
                constraints=constraints)
    start = first.predict(hard, raw_score=True)

    second = fit(steps, is_malware, with_more_weight_on_mistakes(weights, start, is_malware),
                 start)
    results = start + numpy.maximum(second.predict(steps, raw_score=True), 0)
    second = fit(steps, is_malware, with_more_weight_on_mistakes(weights, results, is_malware),
                 start)
    return first, columns, second


def to_trees(booster, columns):
    """Turns the trees of LightGBM into the ones for the file."""
    def add(tree, node):
        if "leaf_value" in node:
            tree.add(round(ONE * node["leaf_value"]))
            return
        question = (columns[node["split_feature"]], int(node["threshold"]))
        place = tree.add(round(ONE * node["internal_value"]), question)
        add(tree, node["left_child"])
        tree.skip[place] = len(tree.value) - place
        add(tree, node["right_child"])

    trees = []
    for one in booster.dump_model()["tree_info"]:
        trees.append(Tree())
        add(trees[-1], one["tree_structure"])
        if max(map(abs, trees[-1].value)) > 32767:
            raise ValueError("a leaf doesn't fit into 16 bits")
    return trees


def leave_out_unused(model):
    """Most limits and a few properties don't show up in any question."""
    used = [set() for _ in model.properties]
    trees = model.trees + model.extra_trees
    for tree in trees:
        for number, step in zip(tree.property, tree.step):
            if number >= 0:
                used[number].add(step)
    new_step = [{step: place for place, step in enumerate(sorted(steps))} for steps in used]
    new_place = numpy.cumsum([len(steps) > 0 for steps in used]) - 1
    for tree in trees:
        tree.step = [new_step[number][step] if number >= 0 else 0
                     for number, step in zip(tree.property, tree.step)]
        tree.property = [int(new_place[number]) if number >= 0 else number
                         for number in tree.property]
    model.properties = [
        (kind, name, [limits[step] for step in sorted(steps)] if kind == "number" else [])
        for (kind, name, limits), steps in zip(model.properties, used) if steps]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--numbers", required=True, help="the folder from read_ember.py")
    parser.add_argument("--programs", required=True, nargs="+", help="from read_programs.py")
    parser.add_argument("--out", required=True, help="the file for the model")
    options = parser.parse_args()
    if any(os.path.basename(path).startswith("test-") for path in options.programs):
        parser.error("the model must not learn the programs for the test")
    begin = time.time()
    say = lambda text: print(f"{time.time() - begin:5.0f} s: {text}", flush=True)

    in_folder = lambda names: glob.glob(os.path.join(options.numbers, names))
    data = load(in_folder("*_train.npz"))
    mask = keep_most_of(data["family"], data["is_malware"])
    data = {name: values[mask] for name, values in data.items()}
    on_pc = load(options.programs)
    numbers = numpy.concatenate([data["numbers"], on_pc["numbers"]])
    names = numpy.concatenate([data["names"], on_pc["names"]])
    is_malware = numpy.append(data["is_malware"], numpy.zeros(len(on_pc["numbers"]), bool))
    weights = numpy.append(numpy.ones(len(data["numbers"])), numpy.where(
        on_pc["is_signed"], WEIGHT_ON_PC_IF_SIGNED, WEIGHT_ON_PC))
    say(f"{is_malware.sum():,} programs are malware, and {(~is_malware).sum():,} are harmless. "
        f"{len(on_pc['numbers']):,} of those come from normal PCs")

    model = Model()
    sample = numpy.random.default_rng(1).permutation(len(numbers))[:200_000]
    model.properties = (
        [("number", name, choose_limits(numbers[sample, i]))
         for i, name in enumerate(properties.NUMBERS)]
        + [("function", name, []) for name in properties.FUNCTIONS]
        + [("library", name, []) for name in properties.LIBRARIES])
    steps = model.steps_of(numbers, names)
    del numbers, names
    first, columns, second = train_both_halves(steps, is_malware, weights)
    model.trees = to_trees(first, columns)
    model.extra_trees = to_trees(second, range(len(PROPERTIES)))
    leave_out_unused(model)
    say(f"the model has {len(model.trees)} and {len(model.extra_trees)} trees, and "
        f"{len(model.properties)} properties")

    # These programs are from the weeks after those for learning.
    test = load(in_folder("*_test.npz"))
    results = model.ask(model.steps_of(test["numbers"], test["names"]))
    can_start = test["numbers"][:, properties.NUMBERS.index("can_start")] == 1
    harmless = numpy.sort(results[~test["is_malware"] & can_start])[::-1]
    model.warning_from = int(harmless[int(WRONG_WARNINGS * len(harmless))]) + 1
    model.comments = [
        "# The learned model of ICE. model/train/train.py has made it from EMBER2024 and from the",
        f"# programs on a few normal PCs, on {datetime.date.today()}. README.md explains it. Don't",
        "# change anything in here by hand."]
    model.write(options.out)
    found = (results[test["is_malware"]] >= model.warning_from).mean()
    say(f"it warns from {model.warning_from} on, and finds {found:.1%} of the malware")


if __name__ == "__main__":
    main()
