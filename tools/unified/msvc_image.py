"""Whether a DLL of the live check with cl.exe has the form for which its pair was built. Pure.

A compiler or a linker that does not know an option, or gives it up, goes on without it. The pair is a second copy of
another one then, and the results would still name the option as covered. So the bytes of the image are asked. This
module reads them itself: a fault of the product's own reader must not hide that a form is not there."""
from __future__ import annotations

import re
import struct
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from patchtrace.unified.ir.pe_tables import Primary, Section
from tools.unified.msvc_listing import Table

DISPATCH = '__guard_dispatch_icall_fptr'            # the slot through which a call goes with /guard:cf
FUNC_INFO_3 = 0x19930522
_RELATIVE = struct.Struct('<i')
_THROUGH_SLOT = re.compile(rb'\xff[\x15\x25](?=(.{4}))', re.DOTALL)         # CALL and JMP through [RIP + n]


@dataclass(frozen=True)
class Image:
    read: Callable[[int, int], bytes]       # the bytes at an RVA, fewer where the file has no more
    sections: Sequence[Section]
    slots: Mapping[int, str]                # RVA of an import slot -> `<dll>!<name>`
    primaries: Mapping[int, Primary]        # the .pdata entry of each function, by its RVA
    symbols: Mapping[str, int]              # of the map file, with the function in place of a jump to it

    def _data(self, *, code: bool) -> Iterable[tuple[int, bytes]]:
        return ((section.start, self.read(section.start, section.end - section.start)) for section in self.sections
                if section.executable == code)

    def find(self, table: Table) -> int | None:
        """Where the entries of a table of the listing lie. cl stores RVAs, and its listing says where the table is, or
        nothing when it stands in another segment: there it follows a table of bytes at once, at any address. clang
        stores distances from the table and never says where, but it aligns them."""
        wanted = struct.pack(f'<{len(table.places)}I', *table.places)
        if table.at is not None and self.read(table.at, len(wanted)) == wanted:
            return table.at
        for start, data in self._data(code=False):
            if (at := data.find(wanted)) >= 0:
                return start + at
            for at in range(0, len(data) - len(wanted) + 1, 4):
                if all(place == start + at + step for place, (step,) in
                       zip(table.places, _RELATIVE.iter_unpack(data[at:at + len(wanted)]), strict=True)):
                    return start + at
        return None

    def is_code(self, rva: int) -> bool:
        return any(section.executable and section.start <= rva < section.end for section in self.sections)

    def dispatched(self, function: str) -> int:
        """How often a function calls or jumps through the dispatch slot. The code of the C runtime does it in every
        image, so the function is one of the sources."""
        primary, slot = self.primaries.get(self.symbols.get(function, -1)), self.symbols.get(DISPATCH)
        if primary is None or slot is None:
            return 0
        code = self.read(primary.begin, primary.end - primary.begin)
        return sum(primary.begin + match.end() + 4 + _RELATIVE.unpack(match[1])[0] == slot
                   for match in _THROUGH_SLOT.finditer(code))

    def linked(self, functions: Iterable[str]) -> set[str]:
        """The functions with a jump in the table of an incremental link: jumps of five bytes, one behind the other."""
        places = {self.symbols[name]: name for name in functions if name in self.symbols}
        found = set()
        for start, data in self._data(code=True):
            for match in re.finditer(rb'\xe9(?=(.{4}))', data, re.DOTALL):
                at = match.start()
                name = places.get(start + at + 5 + _RELATIVE.unpack(match[1])[0])
                if name is not None and b'\xe9' in (data[at + 5:at + 6], data[at - 5:at - 4] if at >= 5 else b''):
                    found.add(name)
        return found

    def handler(self, function: str) -> tuple[str, bytes]:
        """(name of the import to which the exception handler of a function only jumps, the FuncInfo that its tables
        begin with); empty when it has no such handler. The one that checks the stack cookie is no import."""
        primary = self.primaries.get(self.symbols.get(function, -1))
        head = b'' if primary is None else self.read(primary.unwind, 4)
        if len(head) < 4 or not head[0] >> 3 & 3:       # the flags EHANDLER and UHANDLER
            return '', b''
        words = self.read(primary.unwind + 4 + 2 * (head[2] + (head[2] & 1)), 8)
        if len(words) < 8:
            return '', b''
        rva, tables = struct.unpack('<II', words)
        jump = self.read(rva, 6)
        slot = rva + 6 + _RELATIVE.unpack(jump[2:])[0] if len(jump) == 6 and jump[:2] == b'\xff\x25' else -1
        return self.slots.get(slot, '').partition('!')[2], self.read(tables, 40)

    def flags(self, function: str) -> tuple[bool, bool] | None:
        """(compiled with /EHs, has a cleanup) of a function with the tables of C++. Form 4 only says that there are
        states. A function without a `try` has them for its cleanups alone."""
        name, info = self.handler(function)
        if name == '__CxxFrameHandler4' and info:
            return bool(info[0] & 0x20), bool(info[0] & 0x08)
        if name == '__CxxFrameHandler3' and len(info) == 40 and _word(info, 0) == FUNC_INFO_3:
            states = self.read(_word(info, 8), 8 * min(_word(info, 4), 4096))
            return bool(_word(info, 36) & 1), any(action for _to, action in struct.iter_unpack('<iI', states))
        return None


def _word(data: bytes, at: int) -> int:
    return struct.unpack_from('<I', data, at)[0]


def form_of(form: str, image: Image, tables: Sequence[Table], functions: Sequence[str]) -> tuple[bool, str]:
    """(whether the image has the form, what was found). `functions` are the ones that the sources export."""
    if form in ('tables-in-code', 'tables-in-data'):
        places = [at for table in tables if (at := image.find(table)) is not None]
        count = sum(image.is_code(at) == (form == 'tables-in-code') for at in places)
        return count > 0, f'{count} of {len(tables)} jump tables lie there'
    if form == 'guard-calls':
        names = [name for name in functions if '_pointer_' in name]
        count = sum(image.dispatched(name) > 0 for name in names)
        return 0 < count == len(names), f'{count} of {len(names)} functions with a call through a pointer use the slot'
    if form == 'link-table':
        count = len(image.linked(functions))
        return 2 * count >= len(functions) > 0, f'{count} of {len(functions)} functions have a jump in such a table'
    if form in ('frame-handler-3', 'frame-handler-4'):
        found = {name for function in functions if (name := image.handler(function)[0])}
        return found == {f'__CxxFrameHandler{form[-1]}'}, 'handlers: ' + (' '.join(sorted(found)) or 'none')
    if form in ('synchronous', 'asynchronous'):
        found = [flags[0] for function in functions if (flags := image.flags(function)) is not None]
        count = found.count(form == 'synchronous')
        return 0 < count == len(found), f'{count} of {len(found)} functions with C++ tables'
    if form == 'cleanup':
        flags = image.flags('cpp_cleanup_same')
        return flags is not None and flags[1], 'cpp_cleanup_same has ' + (
            'no C++ tables' if flags is None else 'a cleanup' if flags[1] else 'no cleanup')
    raise ValueError(f'no such form: {form}')
