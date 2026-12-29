# SPDX-License-Identifier: GPL-3.0-or-later
"""Reads, writes and asks the learned model in model/programs.txt.

In ICE itself, embed_model.cpp and learned_model.cpp do this. README.md explains the format.
"""

import numpy

import properties

LEAF = -1


class Tree:
    """A list of nodes. Right after each question comes the way for a small number."""

    def __init__(self):
        self.property, self.step, self.skip, self.value = [], [], [], []

    def add(self, value, question=(LEAF, 0)):
        """Gives the place of the new node. Without a question, it's a leaf."""
        self.property.append(question[0])
        self.step.append(question[1])
        self.skip.append(0)
        self.value.append(value)
        return len(self.value) - 1

    @staticmethod
    def read(words):
        tree = Tree()
        waiting = []  # questions that still need a way for a larger number
        for word in words:
            if word.startswith("="):
                place = tree.add(int(word[1:]))
                if waiting:
                    question = waiting.pop()
                    tree.skip[question] = place + 1 - question
            else:
                question, value = word.split(":")
                waiting.append(tree.add(int(value), tuple(map(int, question.split(".")))))
        return tree

    def __str__(self):
        return " ".join(f"={value}" if number == LEAF else f"{number}.{step}:{value}"
                        for number, step, value in zip(self.property, self.step, self.value))

    def ask(self, steps):
        """Gives the number at the leaf for many programs at once."""
        asks, step, skip, value = map(numpy.array, (self.property, self.step, self.skip,
                                                    self.value))
        node = numpy.zeros(len(steps), int)
        programs = numpy.arange(len(steps))  # all that aren't at a leaf yet
        while len(programs) > 0:
            place = node[programs]
            is_question = asks[place] != LEAF
            programs, place = programs[is_question], place[is_question]
            is_small = steps[programs, asks[place]] <= step[place]
            node[programs] = place + numpy.where(is_small, 1, skip[place])
        return value[node]


def shortest(number):
    return str(int(number)) if number == int(number) else repr(float(number))


class Model:
    def __init__(self):
        self.comments = []
        self.warning_from = 0
        self.properties = []  # the kind, the name and the limits of each
        self.trees = []
        self.extra_trees = []  # these only count if they speak against a program

    @staticmethod
    def read(path):
        model = Model()
        with open(path, encoding="utf-8") as file:
            for line in file:
                kind, *words = line.split() or ["#"]
                if kind.startswith("#"):
                    model.comments.append(line.rstrip("\n"))
                elif kind == "warning_from":
                    model.warning_from = int(words[0])
                elif kind == "tree":
                    model.trees.append(Tree.read(words))
                elif kind == "extra_tree":
                    model.extra_trees.append(Tree.read(words))
                else:
                    model.properties.append((kind, words[0], list(map(float, words[1:]))))
        return model

    def write(self, path):
        with open(path, "w", encoding="utf-8", newline="\n") as file:
            print(*self.comments, sep="\n", file=file)
            print("warning_from", self.warning_from, file=file)
            for kind, name, limits in self.properties:
                print(kind, name, *map(shortest, limits), file=file)
            for kind, trees in (("tree", self.trees), ("extra_tree", self.extra_trees)):
                for tree in trees:
                    print(kind, tree, file=file)

    def steps_of(self, numbers, names):
        """Works out for many programs how many limits each of their properties is above."""
        columns = []
        for kind, name, limits in self.properties:
            if kind == "number":
                values = numbers[:, properties.NUMBERS.index(name)]
                columns.append(numpy.searchsorted(limits, values))
            elif kind == "function":
                columns.append(names[:, properties.FUNCTIONS.index(name)])
            else:
                place = len(properties.FUNCTIONS) + properties.LIBRARIES.index(name)
                columns.append(names[:, place])
        return numpy.stack(columns, axis=1).astype(numpy.uint8)

    def ask(self, steps):
        """Gives the result for many programs. From warning_from on, ICE warns about them."""
        extra = sum(tree.ask(steps) for tree in self.extra_trees)
        return sum(tree.ask(steps) for tree in self.trees) + numpy.maximum(extra, 0)
