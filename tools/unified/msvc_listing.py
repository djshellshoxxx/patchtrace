"""The jump tables that a compiler listing shows, as the truth for the ones that ingest reads from the image (SPEC-31
03 s12.10). Pure, stdlib only; `tools/live_msvc_check.py` uses it.

cl.exe writes with /FAcs the offset of every instruction, the labels between them and the tables behind the code:

    $LN4@pick:
      0002a	33 c0		 xor	 eax, eax
    $LN10@pick:
      00044	00 00 00 00	 DD	 $LN4@pick

A label is `$LN<number>@<the first ten characters of the function>`, and the numbers start again in each function: two
functions with the same ten characters can have the same labels. The tables in the listing of clang (-S, AT&T syntax)
hold `LBB2_4-.LJTI2_0`; there the map file says where the labels are. What cannot be put together is named in
`Tables.unread`: a form that this module does not know must not look like a program without tables.

`Listing.code` has the code of each function in a form that two builds can be compared by, also of the functions that
the compiler makes of a filter, a handler or a cleanup (`owner_of`)."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import NamedTuple

_FUNCTION = re.compile(r'^(\S+)[ \t]+(PROC|ENDP)\b')
_LABEL = re.compile(r'^([^\s:;]+):\s*(?:;.*)?$')
_CODE = re.compile(r'^\s+([0-9a-f]{5,8})[ \t]+((?:[0-9a-f]{2,16} ?)+)(?:\s+(.*))?$')
_MORE = re.compile(r'^\s+((?:[0-9a-f]{2} ?)+)(?:\s+(.*))?$')
_DATA = re.compile(r'^(?:([^\s;]+)[ \t]+|\s*)D([BD])[ \t]+([^;]*)')
# The operands of an instruction that name a table; the target of a jump (`SHORT $LN2@pick`) is none.
_LABELS_READ = re.compile(r'(?:PTR|FLAT:)\s*(\$LN\d+@[^\s\[\],+]+)|(?<![\w.])(\.LJTI\d+_\d+)')
_JUMP_TABLE = re.compile(r'\$LN\d|\.LJTI')
_WORDS = re.compile(r'\b(?:imagerel|FLAT|OFFSET|SHORT)\b:?\s*', re.IGNORECASE)
_NUMBER = re.compile(r'^[0-9][0-9a-fA-F]*H?$')
_CLANG_FUNCTION = re.compile(r'^("?)([^\s:"]+)\1:\s*# (?:@|-- Begin function)')
_CLANG_PART = re.compile(r'^\.seh_proc\s+("?)([^\s"]+)\1\s*$')     # a handler stands inside the text of its function
_CLANG_ENTRY = re.compile(r'^\s+\.long\s+(LBB\d+_\d+)-\.LJTI')
# through a register, and not a last call of a function whose name begins with r
_COMPUTED_JUMP = re.compile(r'^jmpq?\s+\*?%?r(?:[abcd]x|[sd]i|[sb]p|[89]|1[0-5])$')
_PLACE = re.compile(r'\$LN\d+(?:@[^\s\[\],+*]+)?|\$ehgcr_\d+_\d+|\bLBB\d+_\d+|\.Ltmp\d+')
_NUMBERED = re.compile(r'(\$T|\btv|\$SG|\.L[A-Za-z]+)\d+(?:_\d+)?')         # names of the compiler for its own things
_PART = re.compile(r'\?(?:filt|fin|catch|dtor|unwind)\$\d+@(?:\?0\?(?P<cl>.+)@4HA|0@(?P<clang>.+)@@)'
                   r'|(?P<plain>.+)\$(?:filt|fin|catch|dtor|unwind)\$\d+')
_SYMBOL = re.compile(r'^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16})\s')
_BASE = re.compile(r'^\s*Preferred load address is ([0-9a-f]+)', re.MULTILINE)


class Table(NamedTuple):
    """One jump table, all places as RVAs. `at` is None when the listing does not say where the table lies."""
    at: int | None
    cases: tuple[int, ...]          # where each number leads, through the table of bytes when there is one
    places: tuple[int, ...]         # the entries as they stand
    bytes_at: int | None
    jump: tuple[int, int] | None = None     # the jump that reads it lies here; None when the listing does not say it


class Tables(NamedTuple):
    tables: dict[int, tuple[Table, ...]]    # by the RVA of the function
    unread: tuple[str, ...]
    jumps: int = 0                          # the computed jumps of the listing, each of which can read a table


class Stored(NamedTuple):
    """What ingest stored about one computed jump: the RVA of its block, (cases, `BlockRow.sure`) of its tables, and the
    RVA of the jump."""
    block: int
    tables: tuple[tuple[tuple[int | None, ...], int | None], ...]
    jump: int | None = None


class Finding(NamedTuple):
    state: str      # complete | open | not-read | missing: what was read; wrong: a claim that the listing refutes
    text: str


@dataclass
class _Function:
    name: str
    first: int | None = None                            # the offset of its first instruction
    begins: str = ''                                    # the bytes of that, as hex; '' in a listing of clang
    labels: dict[str, int] = field(default_factory=dict)    # the offset; 0 for a label of clang, which the map has
    reads: list[tuple[str, int]] = field(default_factory=list)  # each label in an operand, and the jumps in front of it
    # The computed jumps: the offset, None in a listing of clang, and the number of labels in front of the jump.
    jumps: list[tuple[int | None, int]] = field(default_factory=list)
    marks: list[str] = field(default_factory=list)      # all labels, in order
    code: list[str] = field(default_factory=list)       # the bytes and the text of its instructions and data


@dataclass(eq=False)
class _Array:
    label: str
    function: _Function | None                          # in which it stands
    width: str                                          # B or D
    values: list[str] = field(default_factory=list)


@dataclass
class Listing:
    functions: list[_Function] = field(default_factory=list)
    arrays: list[_Array] = field(default_factory=list)

    def settled(self, symbols: Mapping[str, int], read: Callable[[int, int], bytes]) -> dict[str, int]:
        """The symbols with the function in place of a jump to it: /INCREMENTAL calls every function through a table of
        jumps. The listing shows whether the function begins with a jump itself."""
        out = dict(symbols)
        for function in self.functions:
            rva = symbols.get(function.name)
            code = read(rva, 5) if rva is not None and function.begins[:2] not in ('', 'e9') else b''
            if len(code) == 5 and code[0] == 0xE9:
                out[function.name] = rva + 5 + int.from_bytes(code[1:], 'little', signed=True)
        return out

    def resolve(self, symbols: Mapping[str, int]) -> Tables:
        """The tables by function, with the RVAs that a map file gives (`read_map`)."""
        tables: dict[int, tuple[Table, ...]] = {}
        unread: list[str] = []
        used: list[_Array] = []
        for function in self.functions:
            reads = self._reads(function)
            used += [array for read in reads for array in read[:2] if isinstance(array, _Array)]
            # of two tables in front of one jump it is not known which one the jump reads
            jumps = Counter(jump for _places, _index, jump in reads)
            try:
                found = [self._table(function, symbols, places, index, jump if jumps[jump] == 1 else None)
                         for places, index, jump in reads]
            except ValueError as error:         # which of the other tables is right is not known then
                unread.append(f'{function.name}: {error}')
                continue
            if found:
                tables[symbols[function.name]] = tuple(dict.fromkeys(found))
        unread += [f'nothing reads the table {array.label}' for array in self.arrays
                   if array.width == 'D' and _JUMP_TABLE.match(array.label) and array not in used]
        return Tables(tables, tuple(unread), sum(len(function.jumps) for function in self.functions))

    def code(self) -> dict[str, tuple[str, ...]]:
        """The code of each function. Equal code has equal lines, wherever it stands and however the compiler numbers
        its labels: these get new numbers, in order. A label of another function is no more than a place in the
        function that this one belongs to. cl writes a handler twice, which is no difference."""
        found: dict[str, list[tuple[str, ...]]] = {}
        for function in self.functions:
            lines, seen = _plain_lines(function), found.setdefault(function.name, [])
            if lines not in seen:
                seen.append(lines)
        return {name: tuple(line for lines in texts for line in lines) for name, texts in found.items()}

    def _array(self, function: _Function, label: str) -> _Array | None:
        """The one in the function when several have the name: a label is unique in its function only. Others stand in
        another segment. The first of them belongs to the first function that reads the label then, and so on: the
        nearest function would be a tie, because a table can stand in front of its function or behind it."""
        arrays = [array for array in self.arrays if array.label == label]
        if own := next((array for array in arrays if array.function is function), None):
            return own
        readers = [each for each in self.functions if any(label == read for read, _jumps in each.reads)]
        apart = [array for array in arrays if not any(array.function is each for each in readers)]
        waiting = [each for each in readers if not any(array.function is each for array in arrays)]
        if len(apart) != len(waiting):
            return None
        return next(array for array, reader in zip(apart, waiting, strict=True) if reader is function)

    def _reads(self, function: _Function) -> list[tuple[_Array | str, _Array | None, int]]:
        """(table of places, table of bytes that was read in front of it, jumps in front of it), as the instructions
        name them. The label alone stands for a table that the listing does not have: no other data has such a label."""
        found: list[tuple[_Array | str, _Array | None, int]] = []
        index = None
        for label, jumps in function.reads:
            array = self._array(function, label)
            if array is not None and array.width == 'B':
                index = array
            else:
                found.append((array or label, index, jumps))
                index = None
        return found

    def _table(self, function: _Function, symbols: Mapping[str, int], places: _Array | str, index: _Array | None,
               jump: int | None) -> Table:
        def place(label: str) -> int:
            if label in symbols:
                return symbols[label]
            if label not in function.labels:
                raise ValueError(f'no place is known for {label}')
            return symbols[function.name] + function.labels[label] - (function.first or 0)

        if function.name not in symbols:
            raise ValueError('the function is not in the map file')
        if isinstance(places, str):
            raise ValueError(f'the table {places} is not in the listing')
        entries = cases = tuple(place(value) for value in places.values)
        if index is not None:
            if not all(_NUMBER.match(value) for value in index.values):
                raise ValueError(f'the table of bytes {index.label} holds something else than numbers')
            numbers = [int(v.rstrip('Hh'), 16 if v[-1] in 'Hh' else 10) for v in index.values]
            if max(numbers) >= len(entries):
                raise ValueError(f'the table of bytes {index.label} does not fit {places.label}')
            cases = tuple(entries[number] for number in numbers)
        at, bytes_at = (place(array.label) if array is not None and array.label in function.labels else None
                        for array in (places, index))
        return Table(at, cases, entries, bytes_at, self._jump(function, symbols, jump))

    @staticmethod
    def _jump(function: _Function, symbols: Mapping[str, int], number: int | None) -> tuple[int, int] | None:
        """Where the computed jump lies. clang gives no offsets, but the map has the labels in front and behind."""
        if number is None or number >= len(function.jumps):
            return None
        (offset, marks), begin = function.jumps[number], symbols[function.name]
        if offset is not None:
            at = begin + offset - (function.first or 0)
            return at, at + 1
        front, behind = ([symbols[label] for label in labels if label in symbols]
                         for labels in (function.marks[:marks], function.marks[marks:]))
        return max([begin, *front]), min([at for at in behind if at > begin], default=1 << 32)


def owner_of(name: str) -> str:
    """The function to which a filter, handler or cleanup belongs; any other function belongs to itself."""
    match = _PART.fullmatch(name)
    return name if match is None else match['cl'] or match['clang'] or match['plain']


def _plain_lines(function: _Function) -> tuple[str, ...]:
    own, owner = {*function.marks, *function.labels}, owner_of(function.name)
    numbers: dict[str, str] = {}

    def place(match: re.Match) -> str:
        label = match[0]
        return numbers.setdefault(label, f'L{len(numbers)}') if label in own else f'(in {owner})'

    lines = [line if line.endswith(':') else _NUMBERED.sub(r'\1', _PLACE.sub(place, line)) for line in function.code]
    return tuple(f'{numbers[line[:-1]]}:' if line.endswith(':') else line for line in lines
                 if not line.endswith(':') or line[:-1] in numbers)


class _Reader:
    """The lines of a listing, one after the other."""

    def __init__(self) -> None:
        self.out = Listing()
        self.function: _Function | None = None
        self.array: _Array | None = None        # to which the next data belong
        self.waiting: list[str] = []            # labels in front of the next line with an offset
        self.here = 0                           # the offset behind the last bytes
        self.at: int | None = None              # the offset of the instruction, None in a listing of clang
        self.raw = ''                           # its bytes, as hex

    def begin(self, name: str | None) -> None:
        self.place(self.here)
        self.array = None
        self.function = None if name is None else _Function(name)
        if self.function is not None:
            self.out.functions.append(self.function)

    def place(self, offset: int) -> None:
        if self.function is not None:
            self.function.labels.update(dict.fromkeys(self.waiting, offset))
        self.waiting.clear()

    def data(self, width: str, label: str | None, values: list[str]) -> None:
        if label is not None:
            self.array = _Array(label, self.function, width)
            self.out.arrays.append(self.array)
        if self.array is not None and self.array.width == width:
            self.array.values += values

    def line(self, line: str) -> None:
        if match := _FUNCTION.match(line):
            self.begin(match[1] if match[2] == 'PROC' else None)
        elif match := _CLANG_FUNCTION.match(line):
            self.begin(match[2])
        elif match := _CLANG_PART.match(line):
            if self.function is None or self.function.name != match[2]:
                self.begin(match[2])
        elif match := _LABEL.match(line):
            self.array = None
            self.waiting.append(match[1])
            if self.function is not None:
                self.function.marks.append(match[1])
                self.function.code.append(f'{match[1]}:')
            if match[1].startswith('LBB') and self.function is not None:
                self.function.labels[self.waiting.pop()] = 0
        elif match := _CLANG_ENTRY.match(line):
            self.data('D', self.waiting[-1] if self.waiting else None, [match[1]])
            self.waiting.clear()
        else:
            self._bytes(line)

    def _bytes(self, line: str) -> None:
        text, label = line, self.waiting[-1] if self.waiting else None
        if match := _CODE.match(line):
            self.at = self.here = int(match[1], 16)
            self.raw, text = match[2].replace(' ', ''), match[3] or ''
            if self.function is not None and self.function.first is None:
                self.function.first, self.function.begins = self.here, match[2].replace(' ', '')
            self.place(self.here)
        elif match := _MORE.match(line):
            text = match[2] or ''
            self.raw += match[1].replace(' ', '')
        else:
            self.at, self.raw = None, ''
        if match:
            self.here += len(match[len(match.groups()) - 1].replace(' ', '')) // 2
        if found := _DATA.match(text):
            values = [_WORDS.sub('', value).strip() for value in found[3].split(',')]
            self.data(found[2], found[1] or label, values)
            if self.function is not None:
                self.function.code.append(f'{self.raw} D{found[2]} {", ".join(values)}')
        elif text.strip() and not text.lstrip().startswith((';', '#', '.')):
            self.array = None
            if self.function is not None:
                code = ' '.join(text.split(';')[0].split('# ')[0].split())
                self.function.code.append(f'{self.raw} {code}')
                self.function.reads += [(match[1] or match[2], len(self.function.jumps))
                                        for match in _LABELS_READ.finditer(code)]
                if _COMPUTED_JUMP.match(code):
                    self.function.jumps.append((self.at, len(self.function.marks)))


def read_listing(text: str) -> Listing:
    reader = _Reader()
    for line in text.splitlines():
        reader.line(line)
    reader.begin(None)
    return reader.out


def read_map(text: str) -> dict[str, int]:
    """Symbol -> RVA from the map file of link.exe or lld-link. A name that stands for two places is left out."""
    base = _BASE.search(text)
    if base is None:
        return {}
    first = int(base[1], 16)
    rows = {(match[1], int(match[2], 16) - first) for line in text.splitlines() if (match := _SYMBOL.match(line))}
    count = Counter(name for name, _rva in rows)
    return {name: rva for name, rva in sorted(rows) if count[name] == 1 and rva > 0}


def judge(stored: Iterable[Stored], truth: Sequence[Table]) -> list[Finding]:
    """What ingest stored for the jumps of one function against the tables of the listing. Only a claim can be wrong: a
    table that counts as complete, or the entries that count as certain. A jump is compared with the table that it
    reads; where the listing does not say which one that is, any table of the function counts."""
    found, left = [], list(truth)
    for jump in stored:
        read = [table for table in truth if table.jump is not None and jump.jump is not None
                and table.jump[0] <= jump.jump < table.jump[1]] or truth
        states = []
        for cases, sure in jump.tables:
            if not cases:
                states.append('open')                       # a target that no table explains
                continue
            claimed = cases if sure is None else cases[:sure]
            fits = [table for table in read if (table.cases == cases if sure is None
                                                else table.cases[:len(claimed)] == claimed)]
            states.append('wrong' if not fits else 'complete' if sure is None else 'open')
            for table in fits[:1]:
                if table in left:
                    left.remove(table)
        state = next((s for s in ('wrong', 'open') if s in states), 'complete') if states else 'not-read'
        found.append(Finding(state, f'jump of block {jump.block:#x}, ' + (
            ', '.join(f'{len(cases)} cases' if sure is None else f'{sure} of {len(cases)} cases certain'
                      for cases, sure in jump.tables) or 'no table')))
    # one of the tables that are left belongs to each jump that has none of them
    spare = sum(finding.state != 'complete' for finding in found) - (len(truth) - len(left) - sum(
        finding.state == 'complete' for finding in found))
    return found + [Finding('missing', f'no jump has the table of {len(table.cases)} cases')
                    for table in left[max(spare, 0):]]


def text_of(text: str, name: str, *, raw: bool = False) -> list[str]:
    """The lines of a listing about one function: its code and the tables that carry its name. Places, bytes and
    comments are left out, unless the lines are wanted as they are."""
    found, block, wanted, inside = [], [], False, False
    for line in [*text.splitlines(), '_TEXT ENDS']:
        begins = re.match(r'^\S+\s+SEGMENT\b', line) or line.lstrip().startswith('.section')
        if begins or re.match(r'^\S+\s+ENDS\b', line):
            found += block if wanted else []
            block, wanted = [], False
            continue
        # the instruction stands behind its last bytes, so on the second line when these need two
        code, whole = _CODE.match(line), line
        more = _MORE.match(line) if inside else None
        inside = code is not None or more is not None
        line = (code[3] or '' if code else more[2] or '' if more else line).split(';')[0].split(' # ')[0].strip()
        if line:
            block.append(whole if raw else line)
            wanted = wanted or re.search(rf'(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])', line) is not None
    return found


def before_jumps(lines: Sequence[str], count: int) -> list[str]:
    """The `count` instructions that end with each jump through a register: how the code selects a case."""
    code = [line for line in lines if not line.endswith(':')]
    ends = [number + 1 for number, line in enumerate(code) if _COMPUTED_JUMP.match(line)]
    return [line for end in ends for line in code[max(end - count, 0):end]]
