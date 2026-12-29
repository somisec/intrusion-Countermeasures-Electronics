# SPDX-License-Identifier: GPL-3.0-or-later
"""Works out what the learned model gets to know about a program.

engine/src/program_properties.cpp does the same inside ICE, and explains what each number is
about. The model only works if both agree, and tests/compare-with-pefile.py checks that.

The descriptions have the form of EMBER2024. There is one for each program, and it says what
pefile found in it, such as the size and the entropy of every section.
"""

import os

import numpy

# The model also gets to know whether a program uses these. They helped most, out of 512
# functions and 99 libraries.
FUNCTIONS = """
    BlockInput CreateCompatibleBitmap CreateToolhelp32Snapshot EnumSystemLocales ExitWindowsEx
    FindNextFile GetClipboardData GetForegroundWindow GetModuleHandle GetProcAddress GetTempPath
    GetThreadContext GetTickCount GetVersionEx InternetOpen InternetOpenUrl LoadLibraryEx
    NtDelayExecution PeekNamedPipe Process32Next RtlAdjustPrivilege SetThreadContext
    SHGetSpecialFolderPath Sleep URLDownloadToFile VirtualAlloc VirtualAllocEx VirtualProtect
    WinExec WriteProcessMemory recv send
""".split()

# It's enough if the name of a library starts like this.
LIBRARIES = """
    advapi32. api-ms-win- api-ms-win-crt- cabinet. comdlg32. d3d imm32. lib msvbvm msvcp msvcr
    msvcrt. ntdll. oleaut32. psapi. python urlmon. user32. vcruntime version. wininet. wldap32.
    ws2_32.
""".split()

# Programs that make other programs smaller leave these names. ICE takes some points away then,
# because many harmless tools are packed. The model doesn't get to know this.
PACKERS = ("upx", ".mpress", "aspack", ".aspack", "pec2", ".petite", "nsp", ".nsp")

# The same goes for PyInstaller, which packs programs in Python. ICE finds its mark at the end of
# the file, but a description doesn't show that. So this looks for its code, see
# find_pyinstaller.py.
PYINSTALLER_LOOKS_LIKE = ("is_64_bit", "start_address", "code_size", "linker")

# Less than this doesn't say much about how random something is.
ENOUGH_CODE = 2 * 1024
ENOUGH_DATA = 20 * 1024
RANDOM_FROM = 7.0

# For small sections, it's nothing special if they are larger in memory.
MUCH_MEMORY_FOR_CODE = 64 * 1024
MUCH_MEMORY = 100_000

# Compilers call the section with the first code by one of these names.
NORMAL_STARTS = {".text", "text", ".code", "code", ".itext", "init", ".textbss"}

LISTS = {
    "EXPORT": "list_of_exports",
    "IMPORT": "list_of_imports",
    "RESOURCE": "list_of_resources",
    "EXCEPTION": "list_of_exceptions",
    "BASERELOC": "list_of_addresses",
    "DEBUG": "list_of_debug_info",
    "TLS": "list_of_thread_memory",
    "LOAD_CONFIG": "list_of_settings",
    "DELAY_IMPORT": "list_of_delayed_imports",
}

CHARACTERISTICS = {"RELOCS_STRIPPED": "cannot_move", "LARGE_ADDRESS_AWARE": "uses_all_memory"}
PROTECTIONS = {
    "DYNAMIC_BASE": "has_random_place",
    "NX_COMPAT": "cannot_run_data",
    "GUARD_CF": "guards_jumps",
    "TERMINAL_SERVER_AWARE": "knows_terminal_servers",
}


def without_last_letter(function):
    """Windows has two versions of functions with a text in them, such as CreateProcessW."""
    has_two_versions = len(function) > 2 and function[-1] in "AW" and "a" <= function[-2] <= "z"
    return function[:-1] if has_two_versions else function


def is_strange(name):
    return not name.strip(" ") or any(not " " <= letter <= "~" for letter in name)


def kind_of(header):
    if "DLL" in (header["coff"].get("characteristics") or []):
        return "library"
    kinds = {"NATIVE": "driver", "WINDOWS_GUI": "window", "WINDOWS_CUI": "terminal"}
    return kinds.get(str(header["optional"].get("subsystem")).removeprefix("IMAGE_SUBSYSTEM_"))


class Section:
    def __init__(self, section):
        self.name = (section["name"] or "").rstrip("\0").lower()
        self.size = section["size"] or 0
        self.entropy = section["entropy"] or 0.0
        self.memory_size = section["vsize"] or 0
        self.can_run = "MEM_EXECUTE" in section["props"]
        self.can_write = "MEM_WRITE" in section["props"]
        self.growth = self.memory_size / max(self.size, 512)


def overlay_of(description):
    """Gives the size and the entropy of what comes after the last section."""
    overlay = description["section"].get("overlay") or {}
    size = overlay.get("size") or 0
    # Some programs have the names of their functions there, for whoever looks for mistakes. ICE
    # knows that part and leaves it out. A description only says how many names there are.
    header = description["header"]["coff"]
    names = header.get("number_of_symbols") or 0
    start = description["general"]["size"] - size
    if names and header.get("pointer_to_symbol_table", 0) >= start and size < 300 * names:
        return 0, 0
    return size, overlay.get("entropy") or 0


def largest(values):
    return max(values, default=0)


def is_dotnet(description):
    return any(one.get("name") == "COM_DESCRIPTOR" and one.get("size")
               for one in description.get("datadirectories") or [])


def numbers_of(description):
    """Gives a dictionary with every number, or None if there are no headers."""
    header = description["header"]
    if not header.get("coff") or not header.get("optional"):
        return None
    optional = header["optional"]
    get = lambda name: optional.get(name) or 0
    version = lambda name: get(f"major_{name}_version") + get(f"minor_{name}_version") / 100
    kind = kind_of(header)

    sections = [Section(one) for one in description["section"].get("sections") or []]
    code = [one for one in sections if one.can_run and one.size >= ENOUGH_CODE]
    changing = [one for one in sections if one.can_write and one.size >= ENOUGH_DATA]
    names = [one.name for one in sections]
    nothing = Section({"name": "", "size": 0, "entropy": 0, "vsize": 0, "props": []})
    # Of several with the same entropy or size, it's always the first one.
    most_random_code = max(code, key=lambda one: one.entropy, default=nothing)
    if most_random_code.entropy == 0:
        most_random_code = nothing
    data = max((one for one in sections if not one.can_run), key=lambda one: one.size,
               default=nothing)
    resources = next((one for one in reversed(sections) if one.name == ".rsrc"), nothing)
    start = nothing
    start_name = (description["section"].get("entry") or "").rstrip("\0").lower()
    if get("address_of_entrypoint") and start_name in names and start_name:
        start = sections[names.index(start_name)]

    imports = description["imports"] or {}
    overlay_size, overlay_entropy = overlay_of(description)
    tools = (description.get("richheader") or [])[::2]  # every second number is a count
    lists = {one.get("name"): one.get("size") or 0
             for one in description.get("datadirectories") or []}
    characteristics = header["coff"].get("characteristics") or []
    protections = optional.get("dll_characteristics") or []

    return {
        "can_start": kind in ("window", "terminal"),
        "is_library": kind == "library",
        "is_driver": kind == "driver",
        "is_for_terminal": kind == "terminal",
        "is_64_bit": get("magic") == 0x20B,

        "code_entropy": most_random_code.entropy,
        "start_entropy": start.entropy,
        "data_entropy": data.entropy,
        "resources_entropy": resources.entropy,
        "changing_entropy": largest(one.entropy for one in changing),
        "overlay_entropy": overlay_entropy,
        "random_code_size": largest(one.size for one in code if one.entropy > RANDOM_FROM),
        "random_changing_size": largest(one.size for one in changing if one.entropy > RANDOM_FROM),

        "sections": len(sections),
        "code_sections": sum(one.can_run for one in sections),
        "changing_sections": sum(one.can_write for one in sections),
        "empty_sections": sum(one.size == 0 for one in sections),
        "changing_code_size": largest(one.size for one in sections
                                      if one.can_run and one.can_write),
        "start_address": get("address_of_entrypoint"),
        "starts_in_strange_place": start is not nothing
                                   and start.name.rstrip(" ") not in NORMAL_STARTS,
        "has_strange_name": any(map(is_strange, names)),
        "has_same_names": len(set(names)) < len(names),
        "memory_step": get("section_alignment"),
        **{ours: lists.get(theirs, 0) for theirs, ours in LISTS.items()},

        "file_size": description["general"]["size"],
        "memory_size": get("sizeof_image"),
        "code_size": most_random_code.size,
        "start_size": start.size,
        "data_size": data.size,
        "resources_size": resources.size,
        "overlay_size": overlay_size,
        "size_of_sections": sum(one.size for one in sections),
        "size_without_code": sum(one.size for one in sections if not one.can_run),
        "growth": largest(one.growth for one in sections
                          if (one.can_run or one.can_write) and one.memory_size > MUCH_MEMORY),
        "code_growth": largest(one.growth for one in sections
                               if one.can_run and one.memory_size >= MUCH_MEMORY_FOR_CODE),

        "functions": sum(map(len, imports.values())),
        "functions_by_number": sum(":ordinal" in one for functions in imports.values()
                                   for one in functions),
        "libraries": len(imports),

        "linker": version("linker"),
        "windows": version("operating_system"),
        "subsystem": version("subsystem"),
        "own_version": version("image"),
        "tools": len(tools),
        "newest_tool": largest(tool & 0xFFFF for tool in tools),
        "headers_start": (header.get("dos") or {}).get("e_lfanew") or 0,
        "headers_size": get("sizeof_headers"),
        "code_in_headers": get("sizeof_code"),
        "data_in_headers": get("sizeof_initialized_data"),
        "zeros_in_headers": get("sizeof_uninitialized_data"),
        "stack": get("sizeof_stack_reserve"),
        "base": get("image_base"),
        "has_checksum": get("checksum") != 0,
        **{ours: theirs in characteristics for theirs, ours in CHARACTERISTICS.items()},
        **{ours: theirs in protections for theirs, ours in PROTECTIONS.items()},
    }


def is_packed(sections):
    return any(name.lower().startswith(PACKERS) for name in sections)


def made_with_pyinstaller(numbers):
    """Answers this for many programs at once."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pyinstaller.txt")
    with open(path, encoding="utf-8") as file:
        known = {tuple(map(float, line.split())) for line in file if not line.startswith("#")}
    columns = [NUMBERS.index(name) for name in PYINSTALLER_LOOKS_LIKE]
    looks = numpy.round(numbers[:, columns].astype(float), 2)
    return numpy.array([tuple(one) in known for one in looks.tolist()], bool)


def names_of(description):
    """Gives the functions that a program uses, and the libraries that they come from."""
    imports = description["imports"] or {}
    functions = {without_last_letter(one) for functions in imports.values() for one in functions
                 if ":ordinal" not in one}
    return functions, {name.lower() for name in imports}


# The names of all numbers, in the order in which the scripts store them.
NUMBERS = list(numbers_of({
    "general": {"size": 0}, "header": {"coff": {"-": 0}, "optional": {"-": 0}}, "section": {},
    "imports": {}}))
