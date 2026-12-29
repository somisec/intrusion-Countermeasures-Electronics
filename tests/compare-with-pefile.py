#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compares ICE's parser for Windows programs with pefile, on real programs.

pefile is a Python library that many people use to look into malware. If both find the same
things in thousands of programs, ICE's parser reads them the right way.

It also asks the learned model about each program. The model has learned from what pefile found,
and in ICE, the numbers come from its own parser. So both ways have to end up at the same score.

    pip install pefile numpy
    python tests/compare-with-pefile.py build/linux/tests/program_dump C:/Windows/System32
"""

import argparse
import collections
import json
import multiprocessing
import os
import subprocess
import sys

import numpy
import pefile

MODEL_FOLDER = os.path.join(os.path.dirname(__file__), "..", "model")
sys.path.append(os.path.join(MODEL_FOLDER, "train"))
import model_file
import properties

# pefile gives up earlier than ICE.
pefile.MAX_SECTIONS = 65536
pefile.MAX_IMPORT_SYMBOLS = 65536
pefile.MAX_IMPORT_NAME_LENGTH = 4096
pefile.MAX_DLL_LENGTH = 4096
pefile.MAX_SYMBOL_NAME_LENGTH = 4096

MODEL = model_file.Model.read(os.path.join(MODEL_FOLDER, "programs.txt"))

PROCESSORS = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0x1C2: "ARM", 0x1C4: "ARM",
              0xAA64: "ARM64"}
DIRECTORIES = ["IMPORT", "DELAY_IMPORT", "EXPORT", "DEBUG", "COM_DESCRIPTOR", "SECURITY"]


def printable(name):
    """The same as add_printable() in program_reader.cpp."""
    return "".join(chr(byte) if 0x20 <= byte < 0x7F else f"\\x{byte:02x}" for byte in name or b"")


def is_program(path):
    try:
        with open(path, "rb") as file:
            start = file.read(64)
            if len(start) < 64 or start[:2] != b"MZ":
                return False
            file.seek(int.from_bytes(start[60:64], "little"))
            return file.read(4) == b"PE\0\0"
    except OSError:
        return False


def find_programs(places):
    for place in places:
        if os.path.isfile(place):
            yield place
        for folder, _, names in os.walk(place):
            for name in names:
                path = os.path.join(folder, name)
                if not os.path.islink(path) and is_program(path):
                    yield path


def is_left_out(program, entry):
    """Windows doesn't load a library if its second list is empty. pefile still shows it."""
    is_64_bit = program.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
    read = program.get_qword_at_rva if is_64_bit else program.get_dword_at_rva
    is_driver = program.OPTIONAL_HEADER.Subsystem == 1
    return not is_driver and read(entry.struct.FirstThunk) == 0


def libraries(entries, delayed):
    # For a few libraries, pefile knows the names behind the numbers. The file only has numbers.
    return [[printable(entry.dll), delayed,
             [one.ordinal if one.import_by_ordinal else printable(one.name)
              for one in entry.imports]]
            for entry in entries]


def overlay_of(program):
    """Gives what comes after the last section, without the signature and without the names of
    functions. The model has only learned from programs without a signature, and the descriptions
    don't say exactly how large the other part is."""
    data = program.__data__
    end = program.get_overlay_data_start_offset()
    known = []
    directories = program.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directories) > 4 and directories[4].Size:
        known.append((directories[4].VirtualAddress, directories[4].Size))
    names = program.FILE_HEADER.PointerToSymbolTable
    if names and program.FILE_HEADER.NumberOfSymbols:
        size = 18 * program.FILE_HEADER.NumberOfSymbols
        known.append((names, size + int.from_bytes(data[names + size:names + size + 4], "little")))
    parts = [(end if end is not None else len(data), len(data))]
    for start, size in known:
        parts = [part for left, right in parts
                 for part in ((left, max(left, min(start, right))),
                              (min(right, max(start + size, left)), right))
                 if part[1] - part[0] >= 8]  # a few bytes only fill up the space
    return b"".join(data[left:right] for left, right in parts)


def to_description(program, imports):
    """Describes a program in the same form as the data that the model has learned from."""
    header, optional = program.FILE_HEADER, program.OPTIONAL_HEADER
    entry = [one for one in program.sections if one.contains_rva(optional.AddressOfEntryPoint)]
    name_of = lambda section: printable(section.Name.rstrip(b"\0"))
    has_bit = lambda prefix, table, value: [name.removeprefix(prefix) for name, bit in table
                                            if value & bit]
    versions = {f"{part}_{ours}_version": getattr(optional, f"{part.capitalize()}{theirs}Version")
                for part in ("major", "minor")
                for ours, theirs in (("linker", "Linker"), ("image", "Image"),
                                     ("operating_system", "OperatingSystem"),
                                     ("subsystem", "Subsystem"))}
    overlay = overlay_of(program)
    return {
        "general": {"size": len(program.__data__)},
        "header": {
            "coff": {
                "characteristics": has_bit("IMAGE_FILE_", pefile.image_characteristics,
                                           header.Characteristics),
            },
            "dos": {"e_lfanew": program.DOS_HEADER.e_lfanew},
            "optional": {
                "magic": optional.Magic,
                "subsystem": pefile.SUBSYSTEM_TYPE.get(optional.Subsystem),
                "dll_characteristics": has_bit("IMAGE_DLLCHARACTERISTICS_",
                                               pefile.dll_characteristics,
                                               optional.DllCharacteristics),
                "address_of_entrypoint": optional.AddressOfEntryPoint,
                "image_base": optional.ImageBase,
                "section_alignment": optional.SectionAlignment,
                "sizeof_code": optional.SizeOfCode,
                "sizeof_initialized_data": optional.SizeOfInitializedData,
                "sizeof_uninitialized_data": optional.SizeOfUninitializedData,
                "sizeof_image": optional.SizeOfImage,
                "sizeof_headers": optional.SizeOfHeaders,
                "sizeof_stack_reserve": optional.SizeOfStackReserve,
                "checksum": optional.CheckSum,
                **versions,
            },
        },
        "section": {
            "entry": name_of(entry[0]) if entry else "",
            "sections": [{"name": name_of(one), "size": one.SizeOfRawData,
                          "entropy": one.get_entropy(), "vsize": one.Misc_VirtualSize,
                          "props": has_bit("IMAGE_SCN_", pefile.section_characteristics,
                                           one.Characteristics)}
                         for one in program.sections],
            "overlay": {"size": len(overlay), "entropy": pefile.SectionStructure.entropy_H(
                None, overlay) if overlay else 0},
        },
        "imports": imports,
        "datadirectories": [{"name": one.name.removeprefix("IMAGE_DIRECTORY_ENTRY_"),
                             "size": one.Size} for one in optional.DATA_DIRECTORY],
        "richheader": (program.parse_rich_header() or {}).get("values") or [],
    }


def numbers_for_the_model(program, libraries):
    """Gives everything that the model gets to know, if it only had pefile to ask."""
    imports = {}
    for name, delayed, functions in libraries:
        if not delayed:
            imports.setdefault(name, []).extend(
                f"{name}:ordinal{one}" if isinstance(one, int) else one for one in functions)
    description = to_description(program, imports)
    numbers = properties.numbers_of(description)
    functions, names = properties.names_of(description)
    steps = MODEL.steps_of(
        numpy.array([list(numbers.values())], numpy.float32),
        numpy.array([[name in functions for name in properties.FUNCTIONS]
                     + [any(one.startswith(name) for one in names)
                        for name in properties.LIBRARIES]]))
    return {
        **{f"number {name}": float(value) for name, value in numbers.items()},
        "functions": sorted(functions),
        "libraries": sorted(names),
        "learned": None if properties.is_dotnet(description)
                   else int(MODEL.ask(steps)[0] * 100 / MODEL.warning_from),
    }


def ask_pefile(path):
    # pefile also gives up if many functions have the same address. In MFC, that's normal.
    program = pefile.PE(path, fast_load=True, max_symbol_exports=65536,
                        max_repeated_symbol=65536)
    program.parse_data_directories(
        [pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{name}"] for name in DIRECTORIES])

    debug = getattr(program, "DIRECTORY_ENTRY_DEBUG", [])
    has_date = not any(entry.struct.Type == 16 for entry in debug)
    date = program.FILE_HEADER.TimeDateStamp
    exports = getattr(program, "DIRECTORY_ENTRY_EXPORT", None)
    overlay = program.get_overlay_data_start_offset()
    sizes = [one.Size for one in program.OPTIONAL_HEADER.DATA_DIRECTORY]
    imports = (libraries([entry for entry in getattr(program, "DIRECTORY_ENTRY_IMPORT", [])
                          if not is_left_out(program, entry)], False)
               + libraries(getattr(program, "DIRECTORY_ENTRY_DELAY_IMPORT", []), True))
    return {
        "processor": PROCESSORS.get(program.FILE_HEADER.Machine, "another processor"),
        "is_64_bit": program.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS,
        "is_dotnet": program.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0
                     if len(program.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 else False,
        "date": date if has_date and date else None,
        "entry_point": program.OPTIONAL_HEADER.AddressOfEntryPoint,
        "memory_size": program.OPTIONAL_HEADER.SizeOfImage,
        "memory_step": program.OPTIONAL_HEADER.SectionAlignment,
        "list_sizes": (sizes + [0] * 16)[:16],
        "sections": [[printable(one.Name.rstrip(b"\0")), one.VirtualAddress, one.Misc_VirtualSize,
                      one.PointerToRawData, one.SizeOfRawData, one.IMAGE_SCN_MEM_READ,
                      one.IMAGE_SCN_MEM_WRITE, one.IMAGE_SCN_MEM_EXECUTE, one.get_entropy()]
                     for one in program.sections],
        "imports": imports,
        "exports": [[printable(one.name), one.ordinal, printable(one.forwarder)]
                    for one in exports.symbols] if exports else [],
        "own_name": printable(exports.name) if exports else "",
        "end_of_sections": overlay if overlay is not None else len(program.__data__),
        **numbers_for_the_model(program, imports),
    }


def simplify(ice, size):
    """Puts ICE's answer in the same form."""
    for section in ice["sections"]:
        section[8] = section[8] or 0.0  # pefile says 0 if there are no bytes
    # ICE knows more about what comes after the last section. pefile calls all of it overlay.
    parts = [ice.pop("signature"), ice.pop("symbols"), ice.pop("overlay")[:2]]
    end = max([0] + [one[3] + one[4] for one in ice["sections"]])
    first = min([start for start, length in parts if length and start >= end], default=size)
    # A few bytes only fill up the space in front of a signature. ICE leaves them out.
    ice["end_of_sections"] = end if 0 < first - end < 8 else first
    for name, value in ice.pop("numbers").items():
        ice[f"number {name}"] = value
    return ice


def are_equal(first, second):
    if isinstance(first, float) or isinstance(second, float):
        return abs(first - second) < 1e-6
    if isinstance(first, list) and isinstance(second, list):
        return len(first) == len(second) and all(map(are_equal, first, second))
    return first == second


def describe(first, second):
    """Shows only the first place where two lists are different."""
    if isinstance(first, list) and isinstance(second, list):
        if len(first) != len(second):
            return f"{len(first)} and {len(second)} entries"
        for number, (one, other) in enumerate(zip(first, second)):
            if not are_equal(one, other):
                return f"[{number}] {describe(one, other)}"
    return f"{str(first)[:100]} and {str(second)[:100]}"


def compare(line):
    """Gives the path, what is different, and which problems ICE has found."""
    ice = json.loads(line)
    path = ice.pop("file")
    if not os.path.exists(path):
        return path, None, []
    try:
        other = ask_pefile(path)
    except pefile.PEFormatError as error:
        return path, ([] if "damaged" in ice else [f"only ICE can read it: {error}"]), []
    except OSError as error:
        return path, [f"pefile: {error}"], []
    if "error" in ice or "damaged" in ice:
        return path, [f"ICE: {ice.get('error', ice.get('damaged'))}"], []
    problems = ice.pop("problems")
    ice.pop("kind")
    ice = simplify(ice, os.path.getsize(path))
    return path, [f"{key}: {describe(ice[key], other[key])}" for key in other
                  if not are_equal(ice[key], other[key])], problems


def ask_ice(program_dump, programs):
    answer = subprocess.run([program_dump], input="\n".join(programs) + "\n",
                            stdout=subprocess.PIPE, check=True, encoding="utf-8")
    lines = answer.stdout.splitlines()
    if len(lines) != len(programs):
        sys.exit(f"program_dump only gave {len(lines)} answers")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("program_dump", help="the program from the build")
    parser.add_argument("places", nargs="+", help="files or folders")
    parser.add_argument("--show", type=int, default=20, help="how many differences to show")
    options = parser.parse_args()

    programs = sorted(set(find_programs(options.places)))
    print(f"Comparing {len(programs):,} programs.", flush=True)
    results = {}
    with multiprocessing.Pool() as pool:
        answers = ask_ice(options.program_dump, programs)
        for path, differences, problems in pool.imap(compare, answers, chunksize=8):
            results[path] = differences, problems

    # Windows is running, so it can update a program after ICE has read it, and before pefile
    # does. If something is different, both look at it again right away.
    for path in [path for path, (differences, _) in results.items() if differences]:
        for answer in ask_ice(options.program_dump, [path]):
            results[path] = compare(answer)[1:]

    different = {path: found for path, (found, _) in results.items() if found}
    gone = sum(found is None for found, _ in results.values())
    for path in list(different)[:options.show]:
        print(path, *different[path], sep="\n    ")
    same = len(results) - len(different) - gone
    print(f"{same:,} programs are the same, and {len(different):,} are different.")
    if gone:
        print(f"{gone:,} programs are gone in the meantime.")
    kinds = collections.Counter(one.split(":")[0] for found in different.values() for one in found)
    for kind, count in kinds.most_common():
        print(f"Different in {count:,} programs: {kind}.")
    all_problems = collections.Counter(one for _, problems in results.values() for one in problems)
    for problem, count in all_problems.most_common():
        print(f"ICE says {count:,} times: {problem}.")
    sys.exit(1 if different else 0)


if __name__ == "__main__":
    main()
