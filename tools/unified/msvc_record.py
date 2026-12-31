"""One pair of real extractor records in the log of a job, so that it can become a fixture.

Whoever reads the result of the hosted run has the log and not the files of the run. `pack` writes the records and
the parsed PE tables of a pair as one gzip and base64 block between two marks, `unpack` takes it out of a log again
(`tools/live_msvc_check.py --unpack LOG --out DIR`). The block holds what ingest read from the image and not the image:
`Recorder` notes the bytes while ingest runs, and `tables_of` gives ingest the same answers without the file."""
from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import itertools
import json
import re
import zlib
from array import array
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.unified.ir.pe_tables import PeTables, Primary, Section

WIDTH = 160
MAX_BYTES = 64 << 20            # that a block may unpack to
_BEGIN = re.compile(r'===== patchtrace-record/1 begin ([a-z0-9-]{1,40}) sha256=([0-9a-f]{64}) =====')
_END = '===== patchtrace-record/1 end ====='
_NAME = re.compile(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,80}')


# --- the block --------------------------------------------------------------------------------------------------------

def wrap(name: str, packed: bytes) -> str:
    text = base64.b64encode(packed).decode('ascii')
    lines = [text[at:at + WIDTH] for at in range(0, len(text), WIDTH)]
    digest = hashlib.sha256(packed).hexdigest()
    return '\n'.join((f'===== patchtrace-record/1 begin {name} sha256={digest} =====', *lines, _END, ''))


def pack(name: str, files: Mapping[str, str]) -> str:
    document = json.dumps(dict(sorted(files.items())), separators=(',', ':')).encode('ascii')
    return wrap(name, gzip.compress(document, 9, mtime=0))


def paths_in(text: str, private: Iterable[str]) -> list[str]:
    """The given paths that stand in a text, in any case and with either slash, also doubled as in JSON."""
    def plain(value: str) -> str:
        return re.sub(r'[\\/]+', '/', value).casefold()
    held = plain(text)
    return [path for path in private if len(plain(path)) > 3 and plain(path) in held]


def unpack(log: str) -> tuple[str, dict[str, str]]:
    """(name of the pair, files) of the first block in the log. Whatever stands in front of a line, such as the time
    that GitHub adds, is left out. Raises ValueError."""
    lines = log.splitlines()
    begin = next(((number, match) for number, line in enumerate(lines) if (match := _BEGIN.search(line))), None)
    if begin is None:
        raise ValueError('the text has no record')
    number, head = begin
    rows = []
    for line in lines[number + 1:]:
        if _END in line:
            break
        rows.append(line.split()[-1] if line.strip() else '')
    else:
        raise ValueError('the end of the record is missing')
    try:
        packed = base64.b64decode(''.join(rows), validate=True)
    except binascii.Error as error:
        raise ValueError(f'the digest of the record cannot be checked: {error}') from None
    if hashlib.sha256(packed).hexdigest() != head[2]:
        raise ValueError('the digest of the record is another one')
    reader = zlib.decompressobj(wbits=31)
    try:
        data = reader.decompress(packed, MAX_BYTES)
    except zlib.error:
        raise ValueError('the record is no gzip') from None
    if reader.unconsumed_tail or not reader.eof:
        raise ValueError('the record is too large or cut off')
    files = json.loads(data)
    if not isinstance(files, dict) or not all(isinstance(text, str) for text in files.values()):
        raise ValueError('the record holds something else than text files')
    if not all(_NAME.fullmatch(name) for name in files):
        raise ValueError('the record has a file name that is not allowed')
    return head[1], files


def write_files(log: Path, directory: Path) -> list[str]:
    """Put the files of every record in the log into `directory`. A file that is there already is an error."""
    text, files = log.read_text(encoding='utf-8', errors='replace'), {}
    begins = [match.start() for match in _BEGIN.finditer(text)] or [0]
    for begin, end in itertools.pairwise((*begins, len(text))):
        files |= unpack(text[begin:end])[1]
    directory.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        with open(directory / name, 'x', encoding='utf-8', newline='\n') as stream:
            stream.write(text)
    return sorted(files)


# --- the parsed image -------------------------------------------------------------------------------------------------

class Recorder:
    """The PE tables of an image that remember what ingest asks them. `tables` is for ingest."""

    def __init__(self, tables: PeTables) -> None:
        self.tables = tables
        self._read: list[tuple[int, bytes]] = []
        self._stops: set[int] = set()           # where the file has no more bytes
        self._pads: dict[int, list[int]] = {}
        self._handlers: dict[int, list[list] | None] = {}
        self._prefix, self._code = tables.prefix_loader, tables.code_loader
        self._pads_of, self._handlers_of = tables.pad_loader, tables.handler_loader
        if self._prefix is not None:
            tables.prefix_loader = self._prefix_seen
        if self._code is not None:
            tables.code_loader = self._code_seen
        if self._pads_of is not None:
            tables.pad_loader = self._pads_seen
        if self._handlers_of is not None:
            tables.handler_loader = self._handlers_seen

    def _prefix_seen(self, rva: int, length: int) -> bytes:
        data = self._prefix(rva, length)
        self._read.append((rva, data))
        if len(data) < length:
            self._stops.add(rva + len(data))
        return data

    def _code_seen(self, rva: int, length: int) -> bytes | None:
        self._prefix_seen(rva, length)
        return self._code(rva, length)

    def _pads_seen(self, primary: Primary) -> Sequence[int]:
        found = self._pads_of(primary)
        self._pads[primary.begin] = list(found)
        return found

    def _handlers_seen(self, primary: Primary) -> Sequence[tuple[int, bytes]] | None:
        found = self._handlers_of(primary)
        self._handlers[primary.begin] = None if found is None else [[rva, data.hex()] for rva, data in found]
        return found

    def document(self, base: Mapping[str, object]) -> dict:
        """`base` is the view that the fixtures of the repository have already (`live_unified_check.pe_json`)."""
        spans: list[tuple[int, bytearray]] = []
        for rva, data in sorted(self._read):
            if spans and rva <= spans[-1][0] + len(spans[-1][1]):
                begin, held = spans[-1]
                held += data[max(begin + len(held) - rva, 0):]
            elif data:
                spans.append((rva, bytearray(data)))
        return {**base, 'other_relocs': list(self.tables.other_relocs),
                'image': {'bytes': {str(rva): data.hex() for rva, data in spans}, 'stops': sorted(self._stops)},
                'slots': {str(rva): name for rva, name in sorted(self.tables.import_slots().items())},
                'pads': {str(rva): pads for rva, pads in sorted(self._pads.items())},
                'handlers': {str(rva): parts for rva, parts in sorted(self._handlers.items())}}


def _bytes_of(image: Mapping) -> Callable[[int, int], bytes]:
    spans = sorted((int(rva), bytes.fromhex(data)) for rva, data in image['bytes'].items())
    stops = frozenset(image['stops'])

    def read(rva: int, length: int) -> bytes:
        data = next((held[rva - begin:][:length] for begin, held in spans if begin <= rva < begin + len(held)), b'')
        if len(data) < length and rva + len(data) not in stops:
            raise LookupError(f'the {length} bytes at {rva:#x} are not recorded')
        return data
    return read


def tables_of(document: Mapping) -> PeTables:
    """The PE tables of a recorded image. A question that ingest did not ask when it was recorded raises LookupError: a
    rule that reads more needs a new record."""
    tables = PeTables(
        image_base=document['image_base'], size_of_image=document['size_of_image'],
        sections=tuple(Section(*section) for section in document['sections']),
        relocs=array('I', document['relocs']), other_relocs=array('I', document['other_relocs']),
        warnings=list(document['warnings']),
        primaries={int(begin): Primary(int(begin), item['end'], item['unwind'], [tuple(c) for c in item['chunks']])
                   for begin, item in document['primaries'].items()},
        eh={int(begin): item['eh'] for begin, item in document['primaries'].items()})
    if document['image'] is None:
        return tables
    read, slots = _bytes_of(document['image']), {int(rva): name for rva, name in document['slots'].items()}

    def code(rva: int, length: int) -> bytes | None:
        data = read(rva, length)
        return data if len(data) == length else None

    def handlers(primary: Primary) -> list[tuple[int, bytes]] | None:
        found = document['handlers'][str(primary.begin)]
        return None if found is None else [(rva, bytes.fromhex(data)) for rva, data in found]

    tables.prefix_loader, tables.code_loader, tables.slot_loader = read, code, lambda: slots
    tables.pad_loader = lambda primary: document['pads'][str(primary.begin)]
    tables.handler_loader = handlers
    return tables


def pe_document(reader: VerifiedArtifactReader, recorder: Recorder) -> dict:
    from tools.live_unified_check import pe_json
    return recorder.document(pe_json(reader, recorder.tables))
