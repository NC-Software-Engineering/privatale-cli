# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 NC Software Engineering
#
# This file is part of privatale-cli.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
"""Read link events from the independent MD4C CommonMark parser (UTF-8 ABI)."""
import ctypes as c
import ctypes.util
from functools import cache
from html.entities import html5
import re


Event = c.CFUNCTYPE(c.c_int, c.c_int, c.c_void_p, c.c_void_p)
Text = c.CFUNCTYPE(c.c_int, c.c_int, c.c_void_p, c.c_uint, c.c_void_p)


class Parser(c.Structure):
    _fields_ = [("abi", c.c_uint), ("flags", c.c_uint),
                ("enter_block", Event), ("leave_block", Event),
                ("enter_span", Event), ("leave_span", Event), ("text", Text),
                ("debug", c.c_void_p), ("reserved", c.c_void_p)]


def decode_entity(text):
    if re.fullmatch(r"&#(?:[xX][0-9a-fA-F]{1,6}|[0-9]{1,7});", text):
        digits = text[2:-1]
        point = int(digits[1:], 16) if digits[0].lower() == "x" else int(digits)
        return chr(point) if 0 < point <= 0x10ffff and not 0xd800 <= point <= 0xdfff else "\ufffd"
    return html5.get(text[1:], text)


class Attribute(c.Structure):
    _fields_ = [("data", c.c_void_p), ("size", c.c_uint),
                ("types", c.POINTER(c.c_int)), ("offsets", c.POINTER(c.c_uint))]

    def decoded(self):
        raw = c.string_at(self.data, self.size).decode("utf-8")
        if "&" not in raw:
            return raw
        # Decode only MD_TEXT_ENTITY spans. Escaped literal ampersands remain literal.
        parts = []
        i = 0
        while self.offsets[i] < self.size:
            start, end = self.offsets[i], self.offsets[i + 1]
            data = c.string_at(self.data + start, end - start).decode("utf-8")
            parts.append(decode_entity(data) if self.types[i] == 4 else data)
            i += 1
        return "".join(parts)


@cache
def parser_function():
    library = ctypes.util.find_library("md4c")
    if not library:
        raise SystemExit("Full Markdown validation of this input requires the MD4C system library")
    parse = c.CDLL(library).md_parse
    parse.argtypes = [c.c_char_p, c.c_uint, c.POINTER(Parser), c.c_void_p]
    parse.restype = c.c_int
    return parse


def destinations(source):
    parse = parser_function()
    found = []
    image_depth = 0

    @Event
    def enter(kind, detail, _):
        nonlocal image_depth
        if kind == 3:  # MD_SPAN_IMG
            image_depth += 1
        elif kind == 2 and not image_depth:  # MD_SPAN_A_DETAIL starts with href
            found.append(c.cast(detail, c.POINTER(Attribute)).contents.decoded())
        return 0

    @Event
    def leave(kind, _detail, _):
        nonlocal image_depth
        if kind == 3:
            image_depth -= 1
        return 0

    ignore = Event(lambda *_: 0)
    parser = Parser(0, 0x100 | 0x200 | 0x800, ignore, ignore, enter, leave, Text(lambda *_: 0), None, None)
    data = source.encode("utf-8")
    if parse(data, len(data), c.byref(parser), None) != 0:
        raise ValueError("Markdown parse failed")
    return found
