"""The live check with cl.exe (tools/live_msvc_check.py) without a compiler and without Ghidra: the expectation table
against the sources, the judgement of the stored rows, the build plan and the options of the tool."""
from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import live_msvc_check as tool  # noqa: E402

from tools.unified import msvc_build, msvc_expect, msvc_record  # noqa: E402
from tools.unified.msvc_expect import Function, Row  # noqa: E402

MSVC = ROOT / 'tests' / 'fixtures' / 'unified' / 'msvc'


# --- the expectation table --------------------------------------------------------------------------------------------

def exported(source: str) -> list[str]:
    """The functions that a source exports, from its text: `API type name(` or a macro with the name first."""
    text = (MSVC / f'{source}_forms.h').read_text(encoding='utf-8')
    macros = re.findall(r'^#define (\w+)\([^)]*\) \\\n +API ', text, re.MULTILINE)
    names = re.findall(rf'^(?:API [\w ]*?|(?:{"|".join(macros)})\()(\w+)[(,]', text, re.MULTILINE)
    return sorted(set(names) - {'name'})


@pytest.mark.parametrize('source', ('c', 'cpp'))
def test_the_table_names_every_exported_function(source):
    table = [function for function in msvc_expect.load() if function.source == source]
    assert sorted(function.name for function in table) == exported(source)
    # the name says it too, so that a list of functions in a log can be read without the table
    assert all(function.name.endswith('_' + function.expect) for function in table)
    # a form without its unchanged function would not show whether the rule can tell the two apart
    stems = {function.name.rpartition('_')[0] for function in table if function.expect == 'same'}
    alone = {function.name for function in table if function.expect == 'changed'
             and function.name.rpartition('_')[0] not in stems}
    assert alone <= {f'{source}_grow_changed', 'seh_filter_kind_changed', 'sw_more_inside_changed',
                     'sw_more_behind_changed', 'sw_more_away_changed', 'call_getter_changed'}


@pytest.mark.parametrize('source', ('c', 'cpp'))
def test_the_two_builds_differ_where_the_table_says(source):
    """Every use of a form with PICK, NEW_CASE or NEW_BUILD belongs to a function marked `changed`."""
    text = (MSVC / f'{source}_forms.h').read_text(encoding='utf-8')
    marked = {name for name, rest in re.findall(r'^[A-Z_]+\((\w+_(?:same|changed))(.*)$', text, re.MULTILINE)
              if any(mark in rest for mark in ('PICK(', 'NEW_CASE(', 'OLD_CASE('))}
    twice = [name for name in re.findall(r'^[A-Z_]+\((\w+)', text, re.MULTILINE)]
    marked |= {name for name in twice if twice.count(name) == 2}            # one use for each build
    changed = {function.name for function in msvc_expect.load()
               if function.source == source and function.expect == 'changed'}
    assert marked == changed - {f'{source}_grow_changed'}


@pytest.mark.parametrize('source', ('c', 'cpp'))
def test_no_two_functions_with_a_table_have_one_label(source):
    """cl cuts the name of the function in a label to ten characters, and the numbers start again in each function. Two
    functions of one form have the same numbers, so their tables had one name."""
    names = [function.name for function in msvc_expect.load() if function.source == source and function.table]
    assert len({name[:10] for name in names}) == len(names) > 1


def test_the_forms_that_change_in_a_handler_are_marked():
    marked = {function.name for function in msvc_expect.load() if function.part}
    assert marked == {'seh_filter_changed', 'seh_finally_changed', 'seh_abnormal_changed', 'seh_cookie_changed',
                      'cpp_body_changed'}


@pytest.mark.parametrize('change, reason', [
    ({'expect': 'maybe'}, 'expect'), ({'name': 'x y'}, 'name'), ({'words': []}, 'words'), ({'more': 1}, 'more'),
    ({'words': ['colour']}, 'colour'),
])
def test_a_table_with_a_mistake_is_refused(tmp_path, change, reason):
    row = {'name': 'f_changed', 'source': 'c', 'expect': 'changed', 'change': 'x', 'words': ['eh']}
    path = tmp_path / 'expected.json'
    path.write_text(json.dumps({'contract': 'msvc-forms/1', 'words': '', 'functions': [row]}), encoding='utf-8')
    assert msvc_expect.load(path) == [Function('f_changed', 'c', 'changed', 'x', ('eh',), False)]
    path.write_text(json.dumps({'contract': 'msvc-forms/1', 'words': '', 'functions': [{**row, **change}]}),
                    encoding='utf-8')
    with pytest.raises(ValueError, match=reason):
        msvc_expect.load(path)


# --- the judgement ----------------------------------------------------------------------------------------------------

SAME, CHANGED = Function('f_same', 'c', 'same'), Function('f_changed', 'c', 'changed', 'x', ('eh', 'uncovered'))
PLACES = {'f_same': (0x1000, 0x1010), 'f_changed': (0x1100, 0x1120), 'c_grow_changed': (0x1200, 0x1200)}


def row(old, new, verdict='unchanged', proof='UNCH-IR/1', classes=(), limits=(), decision='matched') -> Row:
    return Row(() if old is None else (old,), () if new is None else (new,), decision, verdict, proof, tuple(classes), tuple(limits))


@pytest.mark.parametrize('rows, state, reason', [
    ([row(0x1000, 0x1010)], 'proved', ''),
    ([row(0x1000, 0x1010, 'cosmetic', 'COS-IR/1')], 'proved', ''),
    ([row(0x1000, 0x1010, 'unknown', None, ['cfg'], ['switch-not-compared'])], 'open', 'unknown cfg switch-not-compared'),
    # a proof with another function is the worst fault, also when neither of the two changed
    ([row(0x1000, 0x1120)], 'crossed', '0x1000 -> 0x1120'),
    ([row(0x1080, 0x1010, 'cosmetic', None)], 'crossed', '0x1080 -> 0x1010'),
    ([row(0x1000, 0x1010), row(0x1000, 0x1120)], 'crossed', '0x1000 -> 0x1120'),
    ([row(0x1000, None)], 'crossed', '0x1000 -> none'),
    ([row(0x1000, 0x1120, 'review', None)], 'unpaired', ''),            # no claim that they are the same
    ([row(0x1000, None, 'review', None), row(None, 0x1010, 'review', None)], 'unpaired', ''),
    ([], 'unpaired', ''),
])
def test_an_unchanged_function(rows, state, reason):
    outcome = msvc_expect.judge(SAME, PLACES, rows)
    assert outcome.state == state and reason in outcome.text and outcome.wrong == (state == 'crossed')


@pytest.mark.parametrize('rows, state', [
    ([row(0x1100, 0x1120, 'material', None, ['eh'])], 'told'),
    ([row(0x1100, 0x1120, 'review', None, [], ['uncovered-newer-3'])], 'told'),
    ([row(0x1100, 0x1120, 'review', None, ['size-only'])], 'shown'),            # by another word than expected
    ([row(0x1100, None, 'review', None), row(None, 0x1120, 'review', None)], 'unpaired'),
    ([row(0x1100, 0x1120)], 'hidden'),
    ([row(0x1100, 0x1120, 'cosmetic', None)], 'hidden'),
    ([row(0x1100, 0x1120, 'review', 'COS-PSEUDO/1')], 'hidden'),                 # any proof
    ([row(0x1100, 0x1110)], 'crossed'),                                         # with another function
    ([row(0x1100, 0x1120, 'material', None, ['eh']), row(0x1080, 0x1120)], 'crossed'),
    ([], 'lost'),                                                               # no row says anything
])
def test_a_changed_function(rows, state):
    outcome = msvc_expect.judge(CHANGED, PLACES, rows)
    assert outcome.state == state
    assert outcome.wrong == (state in ('hidden', 'crossed', 'lost'))


def test_a_function_that_the_map_does_not_name_is_wrong():
    assert msvc_expect.judge(CHANGED, {}, []).state == 'no-place' and msvc_expect.judge(CHANGED, {}, []).wrong
    assert msvc_expect.judge(SAME, {}, []).wrong


def test_the_floor_is_a_quarter_of_the_unchanged_functions():
    """A comparison that proves nothing has no wrong proof either."""
    proved = msvc_expect.judge(SAME, PLACES, [row(0x1000, 0x1010)])
    bare = msvc_expect.judge(SAME, PLACES, [row(0x1000, 0x1010, 'unknown', None)])
    assert msvc_expect.enough([proved, bare, bare, bare]) and not msvc_expect.enough([proved, bare, bare, bare, bare])
    assert not msvc_expect.enough([])


OLD = msvc_expect.Code(
    {'f_changed': 0x1100, 'f_same': 0x1000, 'touch': 0x2000, 'stir': 0x2100, 'f_changed$fin$0': 0x3000,
     'f_changed$fin$1': 0x3100, 'f_same$fin$0': 0x3200},
    {'f_changed': ('a',), 'f_same': ('b',), 'touch': ('t',), 'stir': ('s',), 'f_changed$fin$0': ('54',),
     'f_changed$fin$1': ('x',), 'f_same$fin$0': ('x',)})
NEW = msvc_expect.Code({name: rva + 0x40 for name, rva in OLD.places.items()} | {'f_changed$filt$0': 0x3440},
                       {**OLD.texts, 'f_changed$fin$0': ('55',), 'f_changed$filt$0': ('y',)})


def test_the_handlers_whose_code_changed():
    assert msvc_expect.changed_parts(OLD, NEW) == {
        'f_changed': [('old', 'f_changed$fin$0'), ('new', 'f_changed$fin$0'), ('new', 'f_changed$filt$0')]}
    # another number says nothing: the two handlers of a block have traded places, and the row pairs them by their code
    traded = NEW._replace(texts={**OLD.texts, 'f_changed$fin$0': ('x',), 'f_changed$fin$1': ('54',)})
    assert msvc_expect.changed_parts(OLD, traded) == {}


@pytest.mark.parametrize('rows, wrong, words', [
    ([row(0x2000, 0x2040), row(0x3100, 0x3140), row(0x3200, 0x3240)], [], ''),
    ([row(0x3000, 0x3040)], [True], 'f_changed$fin$0'),                 # the code of the handler changed
    ([row(0x3000, 0x3040, 'cosmetic', None)], [True], 'cosmetic'),
    ([row(0x3000, 0x3040, 'review', 'COS-PSEUDO/1')], [True], 'COS-PSEUDO/1'),
    ([row(0x3000, 0x3040, 'review', None, ['constant'])], [], ''),
    ([row(0x3000, None), row(None, 0x3040)], [True, True], 'none'),
    ([row(None, 0x3440)], [True], 'f_changed$filt$0'),                  # only the new build has it
    ([row(0x2000, 0x2140)], [True], 'touch'),                           # two helpers with other code
    ([row(0x2000, 0x9000)], [True], '0x9000'),                          # a function that the listing does not have
    ([row(0x9000, 0x9040)], [], ''),                                    # none of the sources
    ([row(0x3100, 0x3240)], [False], 'f_same$fin$0'),                   # the same code, but of another function
    ([row(0x1100, 0x3040)], [], ''),                                    # `judge` has the functions of the table
])
def test_a_proof_of_a_function_that_the_table_does_not_name(rows, wrong, words):
    found = msvc_expect.joined(('f_same', 'f_changed'), OLD, NEW, rows)
    assert [each.wrong for each in found] == wrong and all(words in each.text for each in found)


def test_a_changed_handler_is_not_the_same_as_that_of_another_function():
    """The new build has its old code elsewhere. It is not unchanged for that reason."""
    new = NEW._replace(texts={**NEW.texts, 'f_same$fin$0': ('54',)})
    [found] = msvc_expect.joined(('f_same', 'f_changed'), OLD, new, [row(0x3000, 0x3240)])
    assert found.wrong


# --- the build --------------------------------------------------------------------------------------------------------

def test_the_variants_cover_the_matrix():
    options = {variant.name: ' '.join((*variant.cl, *variant.link)) for variant in msvc_build.VARIANTS}
    for source, wanted in (('c', ('/O2', '/O1', '/guard:cf', '/INCREMENTAL', '/jumptablerdata')),
                           ('cpp', ('/O2', '/O1', '/EHs', '/EHa', '/d2FH4-', '/guard:cf'))):
        texts = [options[variant.name] for variant in msvc_build.VARIANTS if variant.source == source]
        assert all(any(option in text.split() for text in texts) for option in wanted), source
    assert any('/d2FH4-' not in text for name, text in options.items() if name.startswith('cpp'))
    # c in /EHsc says that an extern "C" function never throws, and every form is one and throws
    assert not any('/EHsc' in text.split() for text in options.values())


def test_cl_gets_a_listing_a_map_and_no_program_database():
    for variant in msvc_build.VARIANTS:
        command = msvc_build.cl_command(variant, 'old', variant.name + '_old')
        assert command[0] == 'cl' and '/FAcs' in command and '/GS' in command and f'/MAP:{variant.name}_old.map' in command
        assert not any(word.lower().startswith(('/zi', '/z7', '/debug', '/pdb')) for word in command)
        # two builds of one source must differ in the source alone
        other = msvc_build.cl_command(variant, 'new', variant.name + '_new')
        assert [word.replace('_new', '_old') for word in other] == command


def test_only_an_incremental_link_has_the_link_table():
    """The linker drops /INCREMENTAL, and with it the table of jumps, when the command also has one of the /OPT options."""
    for variant in msvc_build.VARIANTS:
        command = msvc_build.cl_command(variant, 'old', 'x_old')
        linked = [word for word in command[command.index('/link'):] if word.startswith(('/INCREMENTAL', '/OPT'))]
        assert linked == (['/INCREMENTAL'] if variant.name == 'c-o2-ilt'
                          else ['/INCREMENTAL:NO', '/OPT:REF', '/OPT:NOICF']), variant.name


@pytest.mark.skipif(shutil.which('clang') is None or shutil.which('lld-link') is None
                    or shutil.which('llvm-dlltool') is None, reason='needs clang, lld-link and llvm-dlltool')
def test_clang_builds_pairs_with_readable_listings(tmp_path):
    from tools.unified import msvc_listing
    document = msvc_build.build('clang', tmp_path)
    tables = {function.name for function in msvc_expect.load() if function.table}
    for pair in document['pairs']:
        for side in msvc_build.SIDES:
            stem = tmp_path / f'{pair["name"]}_{side}'
            symbols = msvc_listing.read_map(Path(f'{stem}.map').read_text(encoding='utf-8'))
            found = msvc_listing.read_listing(Path(f'{stem}.lst').read_text(encoding='utf-8')).resolve(symbols)
            assert found.unread == ()
            names = {name for name, rva in symbols.items() if rva in found.tables}
            assert names & tables, pair


# --- the tool ---------------------------------------------------------------------------------------------------------

def test_the_tool_turns_a_block_back_into_files(tmp_path, capsys):
    log = tmp_path / 'job.log'
    log.write_text('PASS x\n' + msvc_record.pack('c-o2', {'c-o2.json': '{}\n'}), encoding='utf-8')
    assert tool.main(['--unpack', str(log), '--out', str(tmp_path / 'files')]) == 0
    assert (tmp_path / 'files' / 'c-o2.json').read_text(encoding='utf-8') == '{}\n'
    assert 'c-o2.json' in capsys.readouterr().out
    log.write_text('PASS x\n', encoding='utf-8')
    assert tool.main(['--unpack', str(log), '--out', str(tmp_path / 'more')]) == 1
    assert not (tmp_path / 'more').exists()


def dll(code: msvc_expect.Code, tables: tuple[str, ...] = ()):
    """`tables` are the functions for which the listing has a jump table."""
    from types import SimpleNamespace

    from tools.unified.msvc_listing import Table, Tables
    truth = Tables({code.places[name]: (Table(None, (1,), (1,), None),) for name in tables}, ())
    return SimpleNamespace(symbols=code.places, code=code, listing='', truth=truth)


def checked(call) -> tuple[list[str], list[str]]:
    """(the failed checks, all lines)"""
    from live_unified_check import Checks
    lines: list[str] = []
    checks = Checks(lines.append)
    call(checks)
    return checks.failures, lines


GOOD = [row(0x1000, 0x1040), row(0x1100, 0x1140, 'review', None, ['eh']), row(0x3000, 0x3040, 'review', None),
        row(None, 0x3440, 'review', None)]


@pytest.mark.parametrize('rows, failed', [
    (GOOD, []),
    ([row(0x1000, 0x1140), *GOOD[1:]], ['M3', 'M4']),       # the proof of an unchanged function with another one
    ([*GOOD[:2], row(0x3000, 0x3040), GOOD[3]], ['M3']),    # the proof of the handler that holds the only change
    ([row(0x2000, 0x2140), *GOOD], ['M3']),                 # the proof of one helper with another one
    ([GOOD[0], row(0x1100, 0x1140), *GOOD[2:]], ['M3']),
])
def test_the_check_of_the_rows(rows, failed):
    functions = [SAME, CHANGED._replace(part=True)]
    failures, lines = checked(lambda checks: tool.check_rows(checks, 'c-o2', functions, dll(OLD), dll(NEW), rows))
    assert [text[:2] for text in failures] == failed
    assert any('1 changed function' in line and '2 changed handlers' in line for line in lines), lines


def test_a_changed_handler_that_the_listing_does_not_show_fails():
    """Otherwise a form of the names that the parser does not know would leave these handlers without a check."""
    functions = [SAME, CHANGED._replace(part=True)]
    plain = msvc_expect.Code(OLD.places, {**OLD.texts, 'f_changed$fin$0': ('54',)})
    moved = msvc_expect.Code({name: rva + 0x40 for name, rva in OLD.places.items()}, plain.texts)
    failures, _lines = checked(lambda checks: tool.check_rows(checks, 'c-o2', functions, dll(plain), dll(moved), GOOD))
    assert [text[:2] for text in failures] == ['M1'] and 'f_changed' in failures[0]
    # one that the map does not name cannot have a row
    lost = NEW._replace(places={name: rva for name, rva in NEW.places.items() if '$' not in name})
    failures, _lines = checked(lambda checks: tool.check_rows(checks, 'c-o2', functions, dll(OLD), dll(lost), GOOD))
    assert 'M1' in [text[:2] for text in failures]


def test_a_changed_handler_without_a_row_is_told():
    functions = [SAME, CHANGED._replace(part=True)]
    failures, lines = checked(lambda checks: tool.check_rows(checks, 'c-o2', functions, dll(OLD), dll(NEW), GOOD[:2]))
    assert not failures and any('no row' in line and 'f_changed$filt$0' in line for line in lines)


def test_a_listing_without_tables_fails():
    """The truth comes from a text in a form that cannot be tested here."""
    from live_unified_check import Checks

    from tools.unified.msvc_listing import Table, Tables
    lines: list[str] = []
    for truth, ok in ((Tables({}, ()), False), (Tables({}, ('f: no place is known',)), False),
                      (Tables({0x1000: (Table(None, (1,), (1,), None),)}, ('nothing reads x',)), False),
                      (Tables({0x1000: (Table(None, (1,), (1,), None),)}, ()), True)):
        checks = Checks(lines.append)
        lines.clear()
        tool.check_listing(checks, 'c-o2 old', truth._replace(jumps=1), '_TEXT\tSEGMENT\nsw_x PROC\n  00000\tff e1\t jmp\t rcx\nsw_x ENDP\n', 'sw_x',
                           wanted=False)
        assert bool(checks.failures) != ok
        # the reader of the log cannot open the listing, so its text is there as it is
        assert ('  00000\tff e1\t jmp\t rcx' in '\n'.join(lines)) != ok


@pytest.mark.parametrize('jump, wanted, unread, ok', [
    ('', False, (), True),                      # comparisons in place of a table are right output
    ('', True, (), False),                      # but this pair exists for its tables
    ('', False, ('nothing reads x',), False),
    (' jmp\t rcx', False, (), False),           # a jump whose table the parser did not find
    (' jmp\t r10', False, (), False),
    (' jmp\t release', False, (), True),        # the last call of a function, as cl /O1 writes it
])
def test_a_compiler_may_make_comparisons_of_every_switch(jump, wanted, unread, ok):
    """cl decides that by the number of cases and by the option for the size, and nothing is wrong or missed then."""
    from types import SimpleNamespace

    from tools.unified import msvc_listing
    text = f'_TEXT\tSEGMENT\nsw_x PROC\n  00000\tff e1\t{jump or " sub ecx, 1"}\nsw_x ENDP\n'
    truth = msvc_listing.read_listing(text).resolve({'sw_x': 0x1000})
    assert truth.tables == {} and truth.jumps == (jump.split()[-1:] in (['rcx'], ['r10']))
    truth = truth._replace(unread=unread)
    given = SimpleNamespace(label='cpp-o1-eha old', symbols={'sw_x': 0x1000}, listing=text, truth=truth, stored=dict,
                            code=msvc_expect.Code({'sw_x': 0x1000}, {'sw_x': ()}))

    def both(checks):
        tool.check_listing(checks, given.label, truth, text, 'sw_x', wanted=wanted)
        tool.check_tables(checks, given, wanted=wanted)
    failures, lines = checked(both)
    assert {failure[:2] for failure in failures} == (set() if ok else {'M1', 'M2'})
    assert any('no jump table and no jump that could read one' in line for line in lines) == ok


@pytest.mark.parametrize('states, ok', [
    (['complete'] * 22 + ['not-read'] * 2, True), (['complete'] * 3, True),
    (['complete'] * 12 + ['not-read'] * 12, True),
    (['complete'] * 11 + ['not-read'] * 13, False), (['not-read'] * 24, False), (['open'] * 24, False),
])
def test_half_of_the_tables_are_read(states, ok):
    """No stored table is wrong where none is read, so the check of the tables needs a floor of its own."""
    from types import SimpleNamespace

    from tools.unified.msvc_listing import Stored, Table, Tables
    table, stored = Table(None, (1, 2), (1, 2), None), {'complete': ((1, 2), None), 'open': ((1, 2), 1)}
    places = {f'sw_{at}': 0x1000 + at for at in range(len(states))}
    given = SimpleNamespace(label='c-o2 old', symbols=places, code=msvc_expect.Code(places, dict.fromkeys(places, ())),
                            listing='', truth=Tables(dict.fromkeys(places.values(), (table,)), ()), stored=lambda: {
            0x1000 + at: [Stored(0x1000 + at, (stored[state],) if state in stored else ())]
            for at, state in enumerate(states)})
    failures, lines = checked(lambda checks: tool.check_tables(checks, given, wanted=True))
    assert bool(failures) != ok
    assert any(f'{states.count("complete")} of {len(states)} jump tables are read in full' in line for line in lines)


def test_a_table_of_a_function_that_the_listing_does_not_have():
    """`__GSHandlerCheckCommon` of the C runtime has a jump table of 45 cases, and only its object file shows it. The
    same claim in a function of the listing is wrong, because the listing shows that it has no such table."""
    from types import SimpleNamespace

    from tools.unified.msvc_listing import Stored, Tables
    places = {'sw_x': 0x1000, '__GSHandlerCheckCommon': 0x2000}
    given = SimpleNamespace(label='c-o1-cfg old', symbols=places, listing='', truth=Tables({}, ()),
                            code=msvc_expect.Code(places, {'sw_x': ()}))
    for rva, ok in ((0x2000, True), (0x1000, False)):
        given.stored = lambda rva=rva: {rva: [Stored(rva, (((rva + 8, rva + 9), None),))]}
        failures, lines = checked(lambda checks: tool.check_tables(checks, given, wanted=False))
        assert [text[:2] for text in failures] == ([] if ok else ['M2'])
        assert any('does not have' in line and '__GSHandlerCheckCommon' in line for line in lines) == ok


@pytest.mark.parametrize('source, tables, proved, failed', [
    ('c', 'a', 'ac', False), ('c', 'a', 'bc', True), ('cpp', 'a', 'bc', False),
    ('c', '', 'bc', False)])                    # cl /O1 makes comparisons of every `switch`
def test_a_function_with_a_table_has_a_proof(source, tables, proved, failed):
    """`b` is written as a `switch` too, but this compiler made no table of it: its proof says nothing about tables."""
    functions = [Function(name, source, 'same', table=name in 'ab') for name in 'abc']
    old = msvc_expect.Code({name: 0x1000 + 16 * at for at, name in enumerate('abc')}, {})
    new = old._replace(places={name: rva + 0x100 for name, rva in old.places.items()})
    rows = [row(old.places[name], new.places[name], *(() if name in proved else ('review', None))) for name in 'abc']
    failures, _lines = checked(lambda checks: tool.check_rows(checks, 'x', functions, dll(old, tables),
                                                              dll(new, tables), rows))
    assert [('jump table' in text) for text in failures] == [True] * failed


def test_the_tables_of_the_listing_are_looked_for_in_the_dll():
    from types import SimpleNamespace

    from tools.unified.msvc_listing import Table, Tables
    truth = Tables({0x1000: (Table(0x1080, (1,), (1,), None), Table(None, (2,), (2,), None))}, ())
    for places, ok in (({1: 0x1080, 2: 0x3000}, True), ({1: 0x1080}, False)):
        image = SimpleNamespace(find=lambda table, places=places: places.get(table.cases[0]))
        given = SimpleNamespace(label='c-o2 old', symbols={'sw_x': 0x1000}, truth=truth, image=image)
        failures, _lines = checked(lambda checks, given=given: tool.check_places(checks, given))
        assert bool(failures) != ok and (ok or 'sw_x' in failures[0])


def test_a_pair_without_its_form_fails():
    """A copy of another pair, under the name of this one."""
    from types import SimpleNamespace

    from tools.unified.msvc_image import Image
    from tools.unified.msvc_listing import Tables
    empty = Image(lambda _rva, _length: b'', (), {}, {}, {})
    given = SimpleNamespace(label='c-o1-cfg old', truth=Tables({}, ()), image=empty)
    pair = {'forms': ['tables-in-code', 'guard-calls'], 'options': '/O1 /guard:cf'}
    failures, _lines = checked(lambda checks: tool.check_forms(checks, pair, [SAME], given))
    assert [text[:2] for text in failures] == ['M7', 'M7'] and all('/O1 /guard:cf' in text for text in failures)


def test_the_floor_counts_only_functions_that_moved():
    """A function that stayed where it was says nothing about code that moved."""
    from live_unified_check import Checks
    functions = [Function(name, 'c', 'same', '', (), False) for name in 'abcde']
    code = msvc_expect.Code({name: 0x1000 + 16 * at for at, name in enumerate('abcde')}, {})
    still = dll(code)
    moved = dll(code._replace(places={**{name: rva + 0x100 for name, rva in code.places.items()}, 'a': 0x1000}))
    lines: list[str] = []
    for proved, ok in (('b', True), ('a', False)):
        checks = Checks(lines.append)
        rows = [row(still.symbols[name], moved.symbols[name], *(() if name == proved else ('review', None)))
                for name in 'abcde']
        outcomes = tool.check_rows(checks, 'c-o2', functions, still, moved, rows)
        assert len(outcomes) == 5 and bool(checks.failures) != ok
        assert any('did not move' in line and line.rstrip().endswith(' a') for line in lines)


def test_the_results_of_two_systems(tmp_path):
    from live_unified_check import Checks

    def results(digest: str, state: str) -> dict:
        side = {'artifact_sha256': 'a' * 64, 'content_digest': digest}
        return {'os': 'Windows', 'pairs': {'c-o2': {'sides': {'older': side, 'newer': side}, 'rows': {'f_same': state}}}}
    path = tmp_path / 'other.json'
    for other, ok in ((results('d' * 64, 'proved'), True), (results('e' * 64, 'proved'), False),
                      (results('d' * 64, 'open'), False), ({'os': 'Windows', 'pairs': {}}, False)):
        checks = Checks(lambda _line: None)
        path.write_text(json.dumps(other), encoding='utf-8')
        tool.check_other(checks, results('d' * 64, 'proved'), path)
        assert bool(checks.failures) != ok


@pytest.mark.parametrize('size, printed', [(tool.MAX_BLOCK, True), (tool.MAX_BLOCK + 1, False)])
def test_a_long_record_is_left_out_and_fails_nothing(size, printed, capsys):
    failures, lines = checked(lambda checks: tool.print_block(checks, 'c-o2', 'x' * size))
    assert not failures and (len(capsys.readouterr().out) == size) == printed
    assert len(lines) == 1 and str(size) in lines[0] and ('left out' in lines[0]) != printed


@pytest.mark.parametrize('asked, failed, recorded', [
    ('c-o2', 'M4 c-o2: 0 of 2 unchanged functions', True), (None, 'M4 c-o2: 0 of 2 unchanged functions', False),
    (None, 'M3 c-o2: none of 1 changed function is hidden', True), ('cpp-o1-eha', '', False),
    (None, 'M3 c-o2-ilt: none of 1 changed function is hidden', False)])
def test_a_wrong_proof_comes_with_its_record(monkeypatch, tmp_path, asked, failed, recorded):
    """The DLLs of a hosted run cannot be had, and a wrong proof has to be looked at."""
    from types import SimpleNamespace
    made = []
    for name in ('check_listing', 'check_places', 'check_forms', 'compare'):
        monkeypatch.setattr(tool, name, lambda *_args, **_options: None)
    monkeypatch.setattr(tool, 'check_tables', lambda *_args, **_options: {})
    monkeypatch.setattr(tool, 'check_rows', lambda checks, *_args: failed and checks.check(failed, False) or [])
    monkeypatch.setattr(tool, 'record', lambda _checks, _pair, _old, _new, _private, work: made.append(work))
    given = dll(OLD)
    given.label, given.side, given.ingest = 'c-o2 old', 'old', lambda: None
    given.reader = SimpleNamespace(sha256='a' * 64)
    given.ir = SimpleNamespace(manifest=SimpleNamespace(limits_hit=(), warnings=(), content_digest='d' * 64))
    args = SimpleNamespace(record=asked, build=tmp_path, out=tmp_path, ghidra_dir=tmp_path)
    pair = {'name': 'c-o2', 'source': 'c', 'forms': [], 'options': '/O2'}
    checked(lambda checks: tool.check_pair(checks, pair, [SAME], given, given, args, tmp_path, {'pairs': {}}))
    # the records of two pairs have a directory each: the second one ended the run with a FileExistsError
    assert made == [tmp_path / 'record' / 'c-o2'] * recorded


def test_missing_results_of_the_other_system_fail(tmp_path):
    """They are missing when the check broke off on the other system. That is a FAIL line and no traceback."""
    path = tmp_path / 'live-msvc-windows.json'
    failures, _lines = checked(lambda checks: tool.check_other(checks, {'pairs': {}}, path))
    assert len(failures) == 1 and path.name in failures[0]


# --- the workflow -----------------------------------------------------------------------------------------------------

def workflow() -> dict:
    yaml = pytest.importorskip('yaml')
    return yaml.safe_load((ROOT / '.github' / 'workflows' / 'live-unified.yml').read_text(encoding='utf-8'))


def test_the_workflow_checks_the_same_dlls_on_both_systems():
    jobs = workflow()['jobs']
    steps = {name: jobs[name]['steps'] for name in ('msvc-windows', 'msvc-linux')}
    commands = {name: [step['run'] for step in found if 'msvc' in step.get('run', '')] for name, found in steps.items()}
    build, check = commands['msvc-windows']
    again, = commands['msvc-linux']
    assert build == 'python tools/unified/msvc_build.py --compiler cl --out fx/msvc'
    pairs = {variant.name for variant in msvc_build.VARIANTS}
    records = []
    for command, where in ((check, 'fx/msvc'), (again, 'windows/fx/msvc')):
        assert command.startswith('python tools/live_msvc_check.py ')
        args = tool.parse_args(command.replace('"$env:GHIDRA_INSTALL_DIR"', 'g').replace('"$GHIDRA_INSTALL_DIR"', 'g')
                               .split()[2:])
        assert args.build == Path(where).resolve() and args.out == Path('live-out').resolve()
        records.append(args.record)
    # each log holds one pair in any case, so the two logs give one of either source
    assert set(records) <= pairs and [record.partition('-')[0] for record in records] == ['c', 'cpp']
    assert args.other_results == Path('windows/live-out/live-msvc-windows.json')
    upload, = (step for step in steps['msvc-windows'] if 'upload-artifact' in step.get('uses', ''))
    assert {'fx/msvc/*.dll', 'fx/msvc/*.map', 'fx/msvc/*.lst', 'fx/msvc/build.json', 'live-out/*.json'} == set(
        upload['with']['path'].split())
    download, = (step for step in steps['msvc-linux'] if 'download-artifact' in step.get('uses', ''))
    assert download['with'] == {'name': upload['with']['name'], 'path': 'windows'}


def test_a_fault_of_the_compiler_check_takes_no_older_check_away():
    """A job is skipped when a job that it needs has failed. So the older jobs know nothing of the compiler check, and
    its job on Linux runs as soon as there are DLLs: it has the record of another pair and compares the results."""
    jobs = workflow()['jobs']
    assert set(jobs) == {'windows', 'linux', 'msvc-windows', 'msvc-linux'}
    assert 'needs' not in jobs['windows'] and jobs['linux']['needs'] == 'windows' and 'if' not in jobs['linux']
    assert not [step for name in ('windows', 'linux') for step in jobs[name]['steps'] if 'msvc_' in step.get('run', '')]
    first, second = jobs['msvc-windows'], jobs['msvc-linux']
    assert 'needs' not in first and second['needs'] == 'msvc-windows'
    built, = (step for step in first['steps'] if 'msvc_build.py' in step.get('run', ''))
    assert first['outputs'] == {'built': '${{ steps.' + built['id'] + '.outcome }}'}
    assert second['if'] == "${{ !cancelled() && needs.msvc-windows.outputs.built == 'success' }}"
    # and one that builds nothing downloads no Ghidra
    named = [step.get('name', '') for step in first['steps']]
    assert named.index(built['name']) < next(at for at, name in enumerate(named) if name.startswith('Install Ghidra'))


@pytest.mark.parametrize('older, newer', [('windows', 'msvc-windows'), ('linux', 'msvc-linux')])
def test_the_jobs_get_ghidra_in_the_same_way(older, newer):
    """The step stands there twice, because each job has a machine of its own."""
    jobs = workflow()['jobs']
    first, second = ([step for step in jobs[name]['steps'] if step.get('name', '').startswith('Install Ghidra')]
                     for name in (older, newer))
    assert len(first) == 1 and first == second
    assert jobs[older]['runs-on'] == jobs[newer]['runs-on']
    actions = ({step['uses'] for step in jobs[name]['steps'] if 'uses' in step} for name in (older, newer))
    assert next(actions) == next(actions)


def test_the_workflow_runs_when_the_code_that_it_checks_changes():
    document = workflow()
    events = document.get('on', document.get(True))
    assert events['push']['paths'] == events['pull_request']['paths']
    listed = set(events['push']['paths'])
    assert listed >= {f'src/patchtrace/unified/{part}/**' for part in ('extract', 'ir', 'facts', 'fusion', 'ladder')}
    assert listed >= {'src/patchtrace/unified/compute.py', 'src/patchtrace/unified/registry.py',
                      'tools/live_msvc_check.py', 'tools/unified/msvc_*.py', 'tests/fixtures/unified/**'}
    # a pattern without a file would never start the workflow
    assert all(list(ROOT.glob(pattern)) for pattern in listed)
