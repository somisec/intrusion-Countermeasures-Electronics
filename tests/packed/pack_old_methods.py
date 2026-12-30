#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Packs a file with the methods that PKZIP had before DEFLATE came out in 1993.

    python tests/packed/pack_old_methods.py <file> <folder>

This writes a ZIP file for each of them into the folder. Nobody uses these methods anymore, but
Windows can still unpack them, so ICE has to do the same. PKWARE describes them in its APPNOTE.TXT.
"""

import collections
import heapq
import itertools
import os
import struct
import sys
import zlib


class Bits:
    """The first bit is at the lowest place of a byte."""

    def __init__(self):
        self.bits = []

    def add(self, value, count):
        self.bits += [value >> i & 1 for i in range(count)]

    def bytes(self):
        return bytes(sum(bit << i for i, bit in enumerate(self.bits[start:start + 8]))
                     for start in range(0, len(self.bits), 8))


def shrink(data):
    """There is a list of texts. Every new one is an old one with one more byte at its end."""
    order = 256  # the next code isn't a text, but says what to do
    parents = {}  # of the texts on the list
    codes = {}  # (parent, byte): the text
    bits = Bits()
    size = 9

    def write(code):
        nonlocal size
        while code >= 1 << size:
            bits.add(order, size)
            bits.add(1, size)
            size += 1
        bits.add(code, size)

    def add(parent, byte):
        """Does the same as the program that unpacks this, so that both have the same list."""
        free = next((code for code in range(257, 1 << 13) if code not in parents), None)
        if free is None:
            return False
        if parent < 256 or parent in parents:  # otherwise, nobody knows this text anymore
            codes[parent, byte] = free
        parents[free] = parent
        return True

    text = data[0]
    for byte in data[1:]:
        if (text, byte) in codes:
            text = codes[text, byte]
            continue
        write(text)
        if not add(text, byte):  # the list is full, so it loses all texts without children
            write(order)
            write(2)
            for code in parents.keys() - set(parents.values()):
                del parents[code]
            codes = {key: code for key, code in codes.items() if code in parents}
            add(text, byte)
        text = byte
    write(text)
    return bits.bytes()


def find_copies(data, window, shortest, longest):
    """Gives single bytes, and (distance, length) for a copy of something that came before."""
    places = collections.defaultdict(list)
    place = 0
    while place < len(data):
        length = distance = 0
        for start in reversed(places[data[place:place + 3]][-100:]):
            if place - start > window:
                break
            same = 0
            while (same < longest and place + same < len(data)
                   and data[start + same] == data[place + same]):
                same += 1
            if same > length:
                length, distance = same, place - start
        if length >= shortest:
            yield distance, length
        else:
            length = 1
            yield data[place]
        for old in range(place, place + length):
            places[data[old:old + 3]].append(old)
        place += length


def reduce(data, factor):
    """First come the copies. Then every byte that is likely after the last one gets a short code."""
    mark = 144
    bits_for_length = 8 - factor
    most = (1 << bits_for_length) - 1
    packed = bytearray()
    for part in find_copies(data, 256 << factor, 4, most + 255 + 3):
        if isinstance(part, int):
            packed += bytes([mark, 0] if part == mark else [part])
        else:
            distance, length = part[0] - 1, part[1] - 3
            packed += bytes([mark, distance >> 8 << bits_for_length | min(length, most)])
            packed += bytes([length - most] if length >= most else [])
            packed.append(distance & 0xFF)

    pairs = collections.defaultdict(collections.Counter)
    for last, byte in zip(b"\0" + packed, packed):
        pairs[last][byte] += 1
    likely = {last: [byte for byte, count in counter.most_common(32) if count > 1]
              for last, counter in pairs.items()}
    bits = Bits()
    for last in reversed(range(256)):
        bits.add(len(likely.get(last, [])), 6)
        for byte in likely.get(last, []):
            bits.add(byte, 8)
    for last, byte in zip(b"\0" + packed, packed):
        if byte in likely[last]:
            bits.add(0, 1)
            bits.add(likely[last].index(byte), max(1, (len(likely[last]) - 1).bit_length()))
        else:
            bits.add(1, 1 if likely[last] else 0)
            bits.add(byte, 8)
    return bits.bytes()


class Codes:
    """Frequent values have short codes."""

    def __init__(self, values, count):
        frequency = collections.Counter(values)
        numbers = itertools.count()
        groups = [(frequency[value] + 1, next(numbers), [value]) for value in range(count)]
        self.lengths = [0] * count
        heapq.heapify(groups)
        while len(groups) > 1:
            first, second = heapq.heappop(groups), heapq.heappop(groups)
            for value in first[2] + second[2]:
                self.lengths[value] += 1
            heapq.heappush(groups, (first[0] + second[0], next(numbers), first[2] + second[2]))
        assert max(self.lengths) <= 16
        self.codes = {}
        code = 0
        for value in sorted(range(count), key=lambda value: (self.lengths[value], value))[::-1]:
            self.codes[value] = code >> 16 - self.lengths[value]
            code += 1 << 16 - self.lengths[value]

    def write_lengths(self, bits):
        groups = []
        for length, same in itertools.groupby(self.lengths):
            count = len(list(same))
            groups += [(length, 16)] * (count // 16) + ([(length, count % 16)] if count % 16 else [])
        bits.add(len(groups) - 1, 8)
        for length, count in groups:
            bits.add(count - 1 << 4 | length - 1, 8)

    def write(self, bits, value):
        for place in reversed(range(self.lengths[value])):  # the highest bit comes first
            bits.add(self.codes[value] >> place & 1, 1)


def implode(data, large_window, literal_codes):
    """Single bytes and copies, like in DEFLATE, but with other codes."""
    low_bits = 7 if large_window else 6
    shortest = 3 if literal_codes else 2
    parts = list(find_copies(data, 64 << low_bits, 3, 63 + 255 + shortest))
    copies = [(distance - 1, length - shortest) for distance, length in
              (part for part in parts if not isinstance(part, int))]
    literals = Codes((part for part in parts if isinstance(part, int)), 256)
    lengths = Codes((min(length, 63) for _, length in copies), 64)
    distances = Codes((distance >> low_bits for distance, _ in copies), 64)
    bits = Bits()
    for codes in ([literals] if literal_codes else []) + [lengths, distances]:
        codes.write_lengths(bits)
    for part in parts:
        if isinstance(part, int):
            bits.add(1, 1)
            if literal_codes:
                literals.write(bits, part)
            else:
                bits.add(part, 8)
        else:
            distance, length = part[0] - 1, part[1] - shortest
            bits.add(0, 1)
            bits.add(distance, low_bits)
            distances.write(bits, distance >> low_bits)
            lengths.write(bits, min(length, 63))
            bits.add(length - 63, 8 if length >= 63 else 0)
    return bits.bytes()


def write_archive(path, name, data, packed, method, flags):
    middle = struct.pack("<HHHHHIIIHH", 10, flags, method, 0, 0x5C21, zlib.crc32(data),
                         len(packed), len(data), len(name), 0)
    header = b"PK\x03\x04" + middle + name + packed
    record = b"PK\x01\x02" + struct.pack("<H", 10) + middle + bytes(14) + name
    end = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(record), len(header), 0)
    with open(path, "wb") as output:
        output.write(header + record + end)


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: python pack_old_methods.py <file> <folder>")
    with open(sys.argv[1], "rb") as file:
        data = file.read()
    name = os.path.basename(sys.argv[1]).encode()
    write_archive(os.path.join(sys.argv[2], "shrink.zip"), name, data, shrink(data), 1, 0)
    for factor in range(1, 5):
        write_archive(os.path.join(sys.argv[2], f"reduce-{factor}.zip"), name, data,
                      reduce(data, factor), 1 + factor, 0)
    for flags in 0, 2, 4, 6:
        write_archive(os.path.join(sys.argv[2], f"implode-{flags}.zip"), name, data,
                      implode(data, flags & 2, flags & 4), 6, flags)


if __name__ == "__main__":
    main()
