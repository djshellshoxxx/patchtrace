"""Live check of the unified engine on the output of a real cl.exe (workflow `live-unified.yml`); never runs a DLL.

usage: python tools/live_msvc_check.py --build DIR --ghidra-dir DIR --out DIR [--python PY] [--other-results FILE]
           [--record PAIR]
       python tools/live_msvc_check.py --unpack LOG --out DIR

DIR is what tools/unified/msvc_build.py wrote: pairs of DLLs with the map file and the listing of the compiler. All of
them are extracted by the product's extractor in one Ghidra JVM, ingested and compared. Each check prints PASS or
FAIL, any FAIL exits 1; INFO lines never do. The results go to OUT/live-msvc-<os>.json.
  M1  the listing of the compiler could be read: its jump tables are the ones in the DLL, and it shows the filters,
      handlers and cleanups that hold a change
  M2  in the functions of the listing, every jump table that ingest calls complete is the one that this jump reads by
      the listing, and so are the entries that it calls certain (SPEC-31 03 s12.10); half of the tables of a DLL are
      read in full, and an INFO line names each other one
  M3  no function in which something changed (tests/fixtures/unified/msvc/expected.json), and no filter, handler or
      cleanup with other code, has a proof or is shown as unchanged, and no such row joins two different functions;
      when the change is told by another word than the expected ones, an INFO line says so
  M4  at least a quarter of the functions that only moved have a proof, in C one with a jump table among them if the
      compiler made any; an INFO line for each one that has none
  M5  (with --other-results, the results of the other system for the SAME DLLs) equal content digests and rows
  M6  the record of a pair (the one of --record, and each one that fails M3) gives the same content again
  M7  the image has the form for which the pair was built (tools/unified/msvc_image.py)
A record is the output of the extractor and the parsed PE tables of one pair, printed between two marks as text. --unpack
turns the records of a log back into files, so that a pair can become a fixture although only the log is there."""
from __future__ import annotations

import argparse
import difflib
import itertools
import json
import os
import platform
import shutil
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [path for path in (str(ROOT), str(ROOT / 'tools')) if path not in sys.path]

from live_unified_check import Checks, compare_with_other, write_json  # noqa: E402

from patchtrace import backend as backend_module  # noqa: E402
from patchtrace.artifact_bytes import VerifiedArtifactReader  # noqa: E402
from patchtrace.backend import BackendConfig  # noqa: E402
from patchtrace.jobs import run_process  # noqa: E402
from patchtrace.unified import extract, store  # noqa: E402
from patchtrace.unified.addressing import AddressMap, PeLayout  # noqa: E402
from patchtrace.unified.compute import IrInputs, compute_stage  # noqa: E402
from patchtrace.unified.contracts import ExtractRequest  # noqa: E402
from patchtrace.unified.extract import runner  # noqa: E402
from patchtrace.unified.ir.ingest import ExpectedSide, ingest  # noqa: E402
from patchtrace.unified.ir.pe_tables import read_pe_tables  # noqa: E402
from patchtrace.unified.ir.reader import IrReader  # noqa: E402
from patchtrace.unified.limits import DEFAULT_LIMITS  # noqa: E402
from patchtrace.unified.sources import GhidriffRun, RawGhidriff, SourceInputs  # noqa: E402
from tools.unified import msvc_expect, msvc_image, msvc_listing, msvc_record  # noqa: E402
from tools.unified.msvc_expect import Code, Function, Outcome, Row  # noqa: E402
from tools.unified.msvc_listing import Stored, Tables  # noqa: E402

SIDES = {'old': 'older', 'new': 'newer'}
HEAP_MB = 3000
SECONDS_PER_DLL = 90            # 5 to 10 here, and 30 for the first one; a JVM that hangs must not use up the job
# Characters of the text that --record prints. The largest pair of clang has 75,000. With the C runtime that cl links in
# it is some 130,000 by an estimate from a real DLL, and the code of cl itself is not in that number.
MAX_BLOCK = 300_000
MAX_EXAMPLE = 120               # lines of a listing that the parser did not understand

# Runs in the external Python beside a copy of the product's extractor script, which starts the JVM once and reuses it.
DRIVER = r'''
import sys, time
import pt_ir_extract
for request in sys.argv[1:]:
    started = time.monotonic()
    code = pt_ir_extract.main(['--request', request])
    print(f'extracted with code {code} in {time.monotonic() - started:.1f} s', flush=True)
'''


class Dll:
    """One DLL with its map file and its listing, and what the product read from it."""

    def __init__(self, build: Path, pair: str, side: str, work: Path) -> None:
        self.side, self.label = side, f'{pair} {side}'
        stem = build / f'{pair}_{side}'
        self.path = stem.with_name(stem.name + '.dll')
        self.listing = stem.with_name(stem.name + '.lst').read_text(encoding='utf-8', errors='replace')
        self.symbols = msvc_listing.read_map(
            stem.with_name(stem.name + '.map').read_text(encoding='utf-8', errors='replace'))
        self.work = work / stem.name
        self.reader = VerifiedArtifactReader.open_path(self.path)
        self.pe = read_pe_tables(self.reader)
        read = self.pe.prefix_loader            # without the recorder: the record holds what ingest reads
        self.recorder = msvc_record.Recorder(self.pe)
        listing = msvc_listing.read_listing(self.listing)
        self.symbols = listing.settled(self.symbols, read)
        self.truth = listing.resolve(self.symbols)
        self.code = Code(self.symbols, listing.code())
        self.image = msvc_image.Image(read, self.pe.sections, self.pe.import_slots(), self.pe.primaries, self.symbols)
        self.ir: IrReader | None = None

    def request(self) -> Path:
        for name in ('out', 'ghidra', 'ir'):
            (self.work / name).mkdir(parents=True)
        limits = {key: value for key, value in DEFAULT_LIMITS.as_dict().items() if key in runner.REQUEST_LIMIT_KEYS}
        request = ExtractRequest(
            side=SIDES[self.side], artifact_path=str(self.path), artifact_sha256=self.reader.sha256, mode='analyze',
            gzf_path=None, gzf_sha256=None, out_dir=str(self.work / 'out'), work_dir=str(self.work / 'ghidra'),
            max_heap_mb=HEAP_MB, analysis_options=runner.default_analysis_options('analyze'), limits=limits)
        path = self.work / 'request.json'
        path.write_text(request.model_dump_json(), encoding='utf-8', newline='\n')
        return path

    @property
    def records(self) -> Path:
        return self.work / 'out' / 'ir.jsonl'

    def ingest(self) -> None:
        result = ingest(self.records, ExpectedSide(SIDES[self.side], self.reader.sha256, self.recorder.tables),
                        out_dir=self.work / 'ir')
        self.ir = IrReader.open(result.directory)

    def stored(self) -> dict[int, list[Stored]]:
        """What ingest stored about the computed jumps, by function, with RVAs in place of the numbers of blocks."""
        found: dict[int, list[Stored]] = {}
        for fid, rva in enumerate(self.ir.functions.rva):
            blocks = self.ir.blocks(fid)
            for block in blocks:
                if block.tables is None or block.chosen:
                    continue
                # the jump is the last instruction of its block
                jump = max(each.rva for each in self.ir.instructions(fid)
                           if block.rva <= each.rva < block.rva + block.size)
                cases = (tuple(None if case is None else blocks[case].rva if case >= 0 else -case for case in table)
                         for table in block.tables)
                found.setdefault(rva, []).append(Stored(block.rva, tuple(zip(cases, block.sure, strict=True)), jump))
        return found

    def close(self) -> None:
        self.reader.close()
        if self.ir is not None:
            self.ir.close()


def extract_all(dlls: Sequence[Dll], backend: BackendConfig, work: Path, checks: Checks) -> bool:
    script = work / 'script'
    script.mkdir()
    (work / 'settings').mkdir()
    (script / extract.PRIVATE_SCRIPT_NAME).write_bytes(extract.script_bytes())
    (script / 'driver.py').write_text(DRIVER, encoding='utf-8', newline='\n')
    command = [backend_module.interpreter(backend), '-B', '-X', 'utf8', str(script / 'driver.py'),
               *(str(dll.request()) for dll in dlls)]
    started = time.monotonic()
    result = run_process(command, cwd=work, env=backend_module._environment(backend, work / 'settings'),
                         cancel=threading.Event(), timeout_seconds=SECONDS_PER_DLL * len(dlls), separate_streams=True)
    checks.info(f'one Ghidra JVM read {len(dlls)} DLLs in {time.monotonic() - started:.0f} s',
                ' '.join(line.rsplit(' ', 2)[1] for line in result.log_tail.splitlines() if 'with code' in line))
    return checks.check('M0 the extractor gave records for every DLL', result.returncode == 0 and all(
        dll.records.is_file() for dll in dlls), result.log_tail + result.stderr_tail)


def compare(old: Dll, new: Dll, work: Path) -> list[Row]:
    """The rows of the unified comparison without any other engine."""
    layouts = [PeLayout(image_base=dll.pe.image_base, size_of_image=dll.pe.size_of_image) for dll in (old, new)]
    sections = [tuple((section.start, section.end) for section in dll.pe.sections) for dll in (old, new)]
    run = GhidriffRun('run-1', '1', RawGhidriff(status='missing', sha256='0' * 64))
    inputs = SourceInputs(older_sha256=old.reader.sha256, newer_sha256=new.reader.sha256, run=run, matches=())
    work.mkdir()
    manifest = compute_stage(inputs, AddressMap(*layouts), result_dir=work, sources=('manual',),
                             ir=IrInputs(old.ir, new.ir, *sections)).manifest
    facts = {each.row_id: each for each in store.read_facts(work, manifest)}
    rows = []
    for row in store.read_rows(work, manifest):
        fact = facts.get(row.row_id)
        rows.append(Row(*(tuple(ref.rva for ref in refs) for refs in (row.older, row.newer)), row.decision,
                        row.materiality, None if fact is None else fact.proof, tuple(row.change_classes),
                        () if fact is None else tuple(fact.limits_hit)))
    return rows


# --- the checks -------------------------------------------------------------------------------------------------------

def only_comparisons(truth: Tables, wanted: bool) -> bool:
    """The compiler made comparisons of every switch, which is right output: no jump of the listing could read a table.
    Not where the pair is there for its tables (`wanted`)."""
    return not (wanted or truth.tables or truth.unread or truth.jumps)


def check_listing(checks: Checks, label: str, truth: Tables, listing: str, example: str, *, wanted: bool) -> None:
    """Every fixture source has switches, so a listing with a computed jump and no table is one that the parser does not
    understand. Then the text of one function with a switch goes to the log, because its reader cannot open the file."""
    if only_comparisons(truth, wanted):
        checks.info(f'M1 {label}: the listing has no jump table and no jump that could read one')
        return
    count = sum(map(len, truth.tables.values()))
    if not checks.check(f'M1 {label}: the listing of the compiler has {count} jump tables, all of them understood',
                        count > 0 and not truth.unread, '; '.join(truth.unread) or 'no jump table was found in it'):
        checks.info(f'M1 {label}: {example} in the listing',
                    '\n'.join(['', *msvc_listing.text_of(listing, example, raw=True)[:MAX_EXAMPLE]]))


def check_places(checks: Checks, dll: Dll) -> None:
    """The entries that the listing gives are in the DLL, so the RVAs were put together correctly."""
    tables = [(rva, table) for rva, found in dll.truth.tables.items() for table in found]
    names = {rva: name for name, rva in dll.symbols.items()}
    lost = [f'{names.get(rva, hex(rva))}: {len(table.places)} entries' for rva, table in tables
            if dll.image.find(table) is None]
    checks.check(f'M1 {dll.label}: {len(tables) - len(lost)} of {len(tables)} tables of the listing are in the DLL',
                 not lost, '; '.join(lost))


def check_forms(checks: Checks, pair: Mapping, functions: Sequence[Function], dll: Dll) -> None:
    tables = [table for found in dll.truth.tables.values() for table in found]
    for form in pair['forms']:
        ok, text = msvc_image.form_of(form, dll.image, tables, [function.name for function in functions])
        checks.check(f'M7 {dll.label}: the image has the form {form} ({text})', ok,
                     f'this pair says nothing about {pair["options"]}')


def check_tables(checks: Checks, dll: Dll, *, wanted: bool) -> dict[str, int]:
    """Only for the functions of the listing. The code of the C runtime has tables too, and no listing shows them."""
    names = {rva: name for name, rva in dll.symbols.items()}
    listed = {dll.symbols[name] for name in dll.code.texts if name in dll.symbols}
    stored, count, wrong = dll.stored(), Counter(), []
    if others := sorted(set(stored) - listed):
        checks.info(f'M2 {dll.label}: the listing does not have these functions with a computed jump',
                    ' '.join(names.get(rva, hex(rva)) for rva in others))
        stored = {rva: jumps for rva, jumps in stored.items() if rva in listed}
    for rva in sorted(set(stored) | set(dll.truth.tables)):
        for finding in msvc_listing.judge(stored.get(rva, ()), dll.truth.tables.get(rva, ())):
            text = f'{names.get(rva, hex(rva))}: {finding.text}'
            count[finding.state] += 1
            if finding.state == 'wrong':
                wrong.append(f'{text}; the listing has '
                             + ' and '.join(str([hex(case) for case in table.cases]) for table in
                                            dll.truth.tables.get(rva, ())))
            elif finding.state != 'complete':
                code = msvc_listing.before_jumps(msvc_listing.text_of(dll.listing, names.get(rva, '')), 14)
                checks.info(f'M2 {dll.label}: {finding.state}', text + ''.join(f'\n     {line}' for line in code[:28]))
    checks.check(f'M2 {dll.label}: no stored table contradicts the listing ('
                 + ', '.join(f'{number} {state}' for state, number in sorted(count.items())) + ')',
                 not wrong, ' | '.join(wrong))
    # Reading them is the purpose of the check, and a table that is not read is never wrong. The DLLs of clang have 22
    # of 24, 20 of 22 and 3 of 3; the two that are missing have no comparison in front of the jump. The sources have
    # some ten forms of `switch`, one or two functions each. So half allows that a few forms of a compiler are not
    # understood, and fails when it is the common one.
    if only_comparisons(dll.truth, wanted):
        return dict(count)
    total = sum(map(len, dll.truth.tables.values()))
    checks.check(f'M2 {dll.label}: {count["complete"]} of {total} jump tables are read in full',
                 0 < total <= 2 * count['complete'], 'fewer than half')
    return dict(count)


def check_rows(checks: Checks, pair: str, functions: Sequence[Function], old: Dll, new: Dll,
               rows: Sequence[Row]) -> list[Outcome]:
    places = {function.name: (old.symbols[function.name], new.symbols[function.name]) for function in functions
              if function.name in old.symbols and function.name in new.symbols}
    outcomes = [msvc_expect.judge(function, places, rows) for function in functions]
    wrong = [outcome for outcome in outcomes if outcome.wrong]
    changed = [outcome for outcome in outcomes if outcome.function.expect == 'changed']
    same = [outcome for outcome in outcomes if outcome.function.expect == 'same']
    parts = check_parts(checks, pair, functions, old, new, rows)
    joined = msvc_expect.joined([function.name for function in functions], old.code, new.code, rows)
    checks.check(f'M3 {pair}: none of {_count(len(changed), "changed function")} and '
                 f'{_count(parts, "changed handler")} is hidden, and no proof joins two functions',
                 not wrong and not any(each.wrong for each in joined),
                 '; '.join([f'{outcome.function.name}: {outcome.state}, {outcome.text}' for outcome in wrong]
                           + [each.text for each in joined if each.wrong]))
    for each in joined:
        if not each.wrong:
            checks.info(f'M3 {pair}: a proof joins two functions with the same code', each.text)
    for outcome in wrong:
        # The compiler may have made the same code of both. Only the listing can show that to the reader of a log.
        texts = [msvc_listing.text_of(dll.listing, outcome.function.name) for dll in (old, new)]
        difference = list(difflib.unified_diff(*texts, 'old', 'new', lineterm='', n=0))
        checks.info(f'M3 {pair}: {outcome.function.name} in the listings',
                    '\n     '.join(['', *difference[:40]]) if difference else 'no difference')
    for outcome in changed:
        if outcome.state in ('shown', 'unpaired'):
            checks.info(f'M3 {pair}: {outcome.function.name} ({outcome.function.change}) is {outcome.state}',
                        f'{outcome.text}; expected one of {" ".join(outcome.function.words)}')
    still = [outcome.function.name for outcome in same if len(set(places.get(outcome.function.name, (0, 1)))) == 1]
    if still:
        checks.info(f'M4 {pair}: these unchanged functions did not move and do not count', ' '.join(still))
    moved = [outcome for outcome in same if outcome.function.name not in still]
    proved = [outcome for outcome in moved if outcome.state == 'proved']
    checks.check(f'M4 {pair}: {len(proved)} of {len(moved)} unchanged functions that moved have a proof',
                 msvc_expect.enough(moved), 'fewer than a quarter')
    if any(function.source == 'c' and function.table for function in functions) and any(
            dll.truth.tables for dll in (old, new)):
        # Without one, no changed `switch` can have a wrong proof, and M3 says nothing about them. The compiler makes no
        # table of some forms (clang -Oz of sw_bytes_same, cl /O1 of all), and a proof for these is none for a table.
        tabled = [outcome.function.name for outcome in proved if all(
            dll.truth.tables.get(dll.symbols[outcome.function.name]) for dll in (old, new))]
        checks.check(f'M4 {pair}: {_count(len(tabled), "unchanged function")} with a jump table proved',
                     bool(tabled), 'without one, M3 says nothing about the tables')
    for outcome in same:
        if outcome.state != 'proved':
            checks.info(f'M4 {pair}: {outcome.function.name} is {outcome.state}', outcome.text)
    return outcomes


def check_parts(checks: Checks, pair: str, functions: Sequence[Function], old: Dll, new: Dll,
                rows: Sequence[Row]) -> int:
    """How many filters, handlers and cleanups have code that the other build does not have. In some forms they hold the
    only change, so a listing without them has names that the parser does not know."""
    found = msvc_expect.changed_parts(old.code, new.code)
    sides = {'old': (old.symbols, [row.older for row in rows]), 'new': (new.symbols, [row.newer for row in rows])}
    parts = [(side, name) for owner in found.values() for side, name in owner]
    count = len({name for _side, name in parts})
    lost = [f'{side} {name}' for side, name in parts if name not in sides[side][0]]
    bare = [function.name for function in functions if function.part and function.name not in found]
    if any(function.part for function in functions):
        checks.check(f'M1 {pair}: the listings show the code of {_count(count, "changed handler")}',
                     not bare and not lost,
                     f'none for {" ".join(bare) or "-"}; not in the map: {" ".join(lost) or "-"}')
    without = [f'{side} {name}' for side, name in parts
               if not any(sides[side][0].get(name) in rvas for rvas in sides[side][1])]
    if without:
        checks.info(f'M3 {pair}: no row has these changed handlers', ' '.join(without))
    return count


def _count(number: int, what: str) -> str:
    return f'{number} {what}{"" if number == 1 else "s"}'


def check_other(checks: Checks, own: Mapping, path: Path) -> None:
    if not checks.check('M5 there are results of the other system', path.is_file(), f'no {path.name}'):
        return
    other = json.loads(path.read_text(encoding='utf-8'))
    for name, pair in own['pairs'].items():
        theirs = other.get('pairs', {}).get(name, {})
        problems = compare_with_other(pair, {**theirs, 'os': other.get('os')})
        rows = [f'{function}: {state} here, {theirs.get("rows", {}).get(function)} there'
                for function, state in pair['rows'].items() if theirs.get('rows', {}).get(function) != state]
        checks.check(f'M5 {name}: the {other.get("os", "other")} run has the same records and rows',
                     not problems and not rows, '; '.join(problems + rows))


def print_table(outcomes: Mapping[str, Sequence[Outcome]]) -> None:
    """One line per function and one column per pair of the same source. `ok`: as expected, by an expected word."""
    for source in ('c', 'cpp'):
        pairs = {name: {outcome.function.name: outcome for outcome in found} for name, found in outcomes.items()
                 if found and found[0].function.source == source}
        if not pairs:
            continue
        lines = [['function', *pairs]]
        for name in next(iter(pairs.values())):
            cells = [pairs[pair][name] for pair in pairs]
            lines.append([name, *('ok' if cell.state in ('proved', 'told') else cell.state for cell in cells)])
        widths = [max(map(len, column)) for column in zip(*lines, strict=True)]
        print('\n'.join('  '.join(cell.ljust(width) for cell, width in zip(line, widths, strict=True)).rstrip()
                        for line in lines), flush=True)


def record(checks: Checks, pair: Mapping, old: Dll, new: Dll, private: Sequence[Path], work: Path) -> None:
    """Print the pair as a block and show that its files alone give the same content."""
    name, files, about = pair['name'], {}, {'pair': dict(pair), 'sides': {}}
    for dll in (old, new):
        stem = f'{name}_{dll.side}'
        files[f'{stem}.ir.jsonl'] = dll.records.read_text(encoding='utf-8')
        files[f'{stem}.pe.json'] = json.dumps(msvc_record.pe_document(dll.reader, dll.recorder), sort_keys=True,
                                              separators=(',', ':')) + '\n'
        about['sides'][dll.side] = {
            'artifact_sha256': dll.reader.sha256, 'content_digest': dll.ir.manifest.content_digest,
            'script_sha256': extract.script_sha256(),
            'functions': {f: rva for f, rva in sorted(dll.symbols.items()) if rva in dll.ir.functions.rva},
            'tables': {str(rva): [list(table.cases) for table in tables] for rva, tables in
                       sorted(dll.truth.tables.items())}}
    files[f'{name}.json'] = json.dumps(about, sort_keys=True, separators=(',', ':')) + '\n'
    block = msvc_record.pack(name, files)
    paths = msvc_record.paths_in(''.join(files.values()), map(str, private))
    if not checks.check(f'M6 {name}: the record has no path of this machine', not paths, f'{len(paths)} paths'):
        return
    again = msvc_record.unpack(block)[1]
    digests = []
    for dll in (old, new):
        stem, out = f'{name}_{dll.side}', work / f'again-{dll.side}'
        out.mkdir(parents=True)
        (out / 'ir.jsonl').write_text(again[f'{stem}.ir.jsonl'], encoding='utf-8', newline='\n')
        tables = msvc_record.tables_of(json.loads(again[f'{stem}.pe.json']))
        (out / 'ir').mkdir()
        digests.append(ingest(out / 'ir.jsonl', ExpectedSide(SIDES[dll.side], dll.reader.sha256, tables),
                              out_dir=out / 'ir').manifest.content_digest)
    if checks.check(f'M6 {name}: the record gives the same content without the DLLs',
                    digests == [dll.ir.manifest.content_digest for dll in (old, new)], str(digests)):
        print_block(checks, name, block)


def print_block(checks: Checks, name: str, block: str) -> None:
    """The record is there for whoever reads the log. One that is too long is no fault of the product, so it fails
    nothing."""
    if len(block) > MAX_BLOCK:
        checks.info(f'M6 {name}: the record is left out', f'it has {len(block)} characters, more than {MAX_BLOCK}')
        return
    checks.info(f'M6 {name}: the record has {len(block)} characters')
    print(block, end='', flush=True)


# --- the run ----------------------------------------------------------------------------------------------------------

def check_pair(checks: Checks, pair: Mapping, functions: Sequence[Function], old: Dll, new: Dll, args, work: Path,
               results: dict) -> list[Outcome]:
    name = pair['name']
    tables = {}
    own = [function for function in functions if function.source == pair['source']]
    wanted = any(form.startswith('tables-') for form in pair['forms'])
    for dll in (old, new):
        without = [function.name for function in own if function.table
                   and not dll.truth.tables.get(dll.symbols.get(function.name, -1))]
        check_listing(checks, dll.label, dll.truth, dll.listing, (without or [own[0].name])[0],
                      wanted=wanted)
        check_places(checks, dll)
        check_forms(checks, pair, own, dll)
        dll.ingest()
        manifest = dll.ir.manifest
        if manifest.limits_hit or manifest.warnings:
            checks.info(f'{dll.label}: ingest', ' '.join((*manifest.limits_hit, *manifest.warnings)))
        tables[SIDES[dll.side]] = check_tables(checks, dll, wanted=wanted)
    bare = [function.name for function in own if function.table and not (old.truth.tables.get(
        old.symbols.get(function.name, -1)) and new.truth.tables.get(new.symbols.get(function.name, -1)))]
    if bare:
        checks.info(f'M2 {name}: no jump table in the listing', ' '.join(bare))
    outcomes = check_rows(checks, name, own, old, new, compare(old, new, work / f'{name}-result'))
    results['pairs'][name] = {
        'options': pair['options'], 'tables': tables, 'rows': {o.function.name: o.state for o in outcomes},
        'sides': {SIDES[dll.side]: {'artifact_sha256': dll.reader.sha256,
                                    'content_digest': dll.ir.manifest.content_digest} for dll in (old, new)}}
    # What a wrong proof stands on is in no other line of the log, and the next run may have another compiler.
    if args.record == name or any(text.startswith(f'M3 {name}: none of') for text in checks.failures):
        private = (args.build, args.out, work, Path.home(), ROOT, args.ghidra_dir)
        record(checks, pair, old, new, private, work / 'record' / name)
    return outcomes


def run(args: argparse.Namespace, checks: Checks, work: Path) -> dict:
    build = json.loads((args.build / 'build.json').read_text(encoding='utf-8'))
    if build.get('contract') != 'msvc-pairs/2' or not build['pairs']:
        raise SystemExit(f'{args.build} has no pairs')
    print(f'built with {build["compiler"]}: ' + ', '.join(f'{p["name"]} ({p["options"]})' for p in build['pairs']))
    results = {'os': platform.system(), 'python': platform.python_version(), 'compiler': build['compiler'],
               'script_sha256': extract.script_sha256(), 'pairs': {}}
    backend = BackendConfig(args.python, str(args.ghidra_dir), 1800)
    functions, dlls = msvc_expect.load(), []
    try:
        for pair in build['pairs']:
            dlls += [Dll(args.build, pair['name'], side, work) for side in SIDES]
        if not extract_all(dlls, backend, work, checks):
            return results
        outcomes = {}
        started = time.monotonic()
        for pair, (old, new) in zip(build['pairs'], itertools.batched(dlls, 2), strict=True):
            outcomes[pair['name']] = check_pair(checks, pair, functions, old, new, args, work, results)
        checks.info(f'ingest and comparison took {time.monotonic() - started:.0f} s')
        if args.record and args.record not in results['pairs']:
            checks.check(f'M6 there is a pair {args.record}', False)
        never = {outcome.function.name for found in outcomes.values() for outcome in found
                 if outcome.function.expect == 'same'} - {outcome.function.name for found in outcomes.values()
                                                          for outcome in found if outcome.state == 'proved'}
        if never:
            checks.info('unchanged functions without a proof in every pair: M3 says nothing about their form',
                        ' '.join(sorted(never)))
        print_table(outcomes)
        if args.other_results:
            check_other(checks, results, args.other_results)
        return results
    finally:
        for dll in dlls:
            dll.close()


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--build', type=lambda text: Path(text).resolve())
    parser.add_argument('--ghidra-dir', type=lambda text: Path(text).resolve())
    parser.add_argument('--out', type=lambda text: Path(text).resolve(), required=True)
    parser.add_argument('--python', default=sys.executable)
    parser.add_argument('--other-results', type=Path)
    parser.add_argument('--record', metavar='PAIR')
    parser.add_argument('--unpack', type=Path, metavar='LOG')
    args = parser.parse_args(argv)
    if args.unpack is None and (args.build is None or args.ghidra_dir is None):
        parser.error('--build and --ghidra-dir are needed')
    return args


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='replace')
    args = parse_args(argv)
    if args.unpack is not None:
        try:
            print('\n'.join(msvc_record.write_files(args.unpack, args.out)))
        except (ValueError, FileExistsError) as error:
            print(f'nothing was unpacked: {error}', file=sys.stderr)
            return 1
        return 0
    args.out.mkdir(parents=True, exist_ok=True)
    checks = Checks()
    work = Path(tempfile.mkdtemp(prefix='ptmsvc-', dir=os.environ.get('RUNNER_TEMP'))).resolve()
    try:
        results = run(args, checks, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    path = args.out / f'live-msvc-{platform.system().lower()}.json'
    write_json(path, results, indent=1)
    print(f'results: {path.name}; ' + (f'{len(checks.failures)} checks FAILED' if checks.failures else 'all checks PASSED'))
    return 1 if checks.failures else 0


if __name__ == '__main__':
    sys.exit(main())
