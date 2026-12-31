# SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
# SPDX-License-Identifier: MIT
"""The declarations for ctypes against the header."""

from ctypes import POINTER, Structure, c_char_p, c_int, c_size_t, c_uint32, c_void_p
from pathlib import Path
import re
import unittest

from truenas_dsd_client import _library

HEADER = Path(__file__).parents[2] / "include/truenas_dsd_client.h"

STRUCTURES = {
    name: value
    for name, value in vars(_library).items()
    if isinstance(value, type) and issubclass(value, Structure) and value is not Structure
}

TYPES = {
    "void": None,
    "int": c_int,
    "uint32_t": c_uint32,
    "size_t": c_size_t,
    "const char *": c_char_p,
    "const char *const *": POINTER(c_char_p),
    "const uint32_t *": POINTER(c_uint32),
    "struct dsd_client *": c_void_p,
    "const struct dsd_client *": c_void_p,
    "struct dsd_client **": POINTER(c_void_p),
}
for name, structure in STRUCTURES.items():
    TYPES[f"const struct {name} *"] = POINTER(structure)
    TYPES[f"struct {name} *"] = POINTER(structure)
    TYPES[f"struct {name} **"] = POINTER(POINTER(structure))


def declaration(text):
    kind, name = re.fullmatch(r"\s*(.*?)(\w+)\s*", text).groups()
    return name, TYPES[kind.strip()]


class Declarations(unittest.TestCase):
    def setUp(self):
        self.header = re.sub(r"^(//|#|extern|\}  //).*\n", "", HEADER.read_text(), flags=re.MULTILINE)
        self.header = re.sub(r"^ +//.*\n", "", self.header, flags=re.MULTILINE)

    def test_structures(self):
        given = {
            name: [declaration(field) for field in fields.split(";")[:-1]]
            for name, fields in re.findall(r"^struct (\w+) \{\n(.*?)^\};\n", self.header, re.M | re.S)
        }
        self.assertEqual(given, {name: structure._fields_ for name, structure in STRUCTURES.items()})
        self.assertEqual(len(given), 7)

    def test_functions(self):
        given = {}
        for result, arguments in re.findall(r"^(\w.*?)\(([^;]*)\);\n", self.header, re.M):
            name, result = declaration(result)
            given[name] = (result, [declaration(argument)[1] for argument in arguments.split(",")])
        self.assertEqual(given, _library.FUNCTIONS)
        self.assertEqual(len(given), 22)


if __name__ == "__main__":
    unittest.main()
