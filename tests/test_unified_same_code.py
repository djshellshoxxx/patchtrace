"""Handlers and destructors that look alike (SPEC-31 05 s2.5, EH-EQ).

The matcher leaves them unpaired or pairs them crosswise, above all in an image without a symbol table. EH-EQ
then compares what they do: their code, and what the functions that they call do. No other row shows a change
behind such a pair, so every kind of change must block the proof, at every depth. The images are hand-built
(`unified_cxx_builder`)."""
from __future__ import annotations

import pytest
from test_unified_cxx_tables import assert_changed, assert_open, assert_proved, guarded, pair, word
from test_unified_uncovered_code import compare
from unified_cxx_builder import FRAME, SLOTS, Image
from unified_facts_builder import ENCODERS, NEW_SHA, OLD_SHA, build_reader, function

from patchtrace.unified.facts import samecode
from patchtrace.unified.facts.datamap import CONFLICT, MAPPED, UNMAPPED, TargetMap
from patchtrace.unified.facts.eh import _Cxx, _names
from patchtrace.unified.facts.fnview import Places
from patchtrace.unified.facts.samecode import MAX_NESTED, SameCode, Side, Unwinding, inside_both
from patchtrace.unified.ir.reader import IrReader

FREE = [('mov_ri', 'EAX', 5), ('mov_ri', 'ECX', 5), ('ret',)]


def calls(*names) -> list:
    return [('sub_rsp', 0x28), *[('call', name) for name in names], ('add_rsp', 0x28), ('ret',)]


def chain(length: int, last: list) -> dict:
    """Two equal cleanups. Each calls its own destructor, and so on: `length` functions behind each of them,
    of which `last` is the code of the last one."""
    out = {}
    for side in 'ab':
        for number in range(length + 1):
            out[f'{side}{number}'] = calls(f'{side}{number + 1}') if number < length else last
    return out


def cleanups(first: str, second: str, **changes):
    return lambda at: {'parse': guarded(at, actions=[(-1, at[first]), (0, at[second]), (0, 0)], **changes)}


def behind(tmp_path, old: dict, new: dict, *, crosswise: bool = True, named: bool = True, newer: dict | None = None,
           older: dict | None = None, **both):
    """The pair of a function whose two cleanups `a0` and `b0` head the chains `old` and `new`. They look
    alike, so the build may have them in another order."""
    sides = [Image(tmp_path, 'old', cleanups('a0', 'b0'), extra=old, unnamed=() if named else (*old,),
                   **both, **(older or {})),
             Image(tmp_path, 'new', cleanups(*('b0', 'a0') if crosswise else ('a0', 'b0')), extra=new,
                   unnamed=() if named else (*new,), stamp=1, shift=0x40, **both, **(newer or {}))]
    r = compare(tmp_path, *sides)
    r.names = {rva: name for name, rva in sides[0].at.items()}
    return r


# --- the same behaviour -------------------------------------------------------------------------------------

@pytest.mark.parametrize('form', [3, 4])
@pytest.mark.parametrize('named', [True, False], ids=['crosswise', 'unpaired'])
@pytest.mark.parametrize('length', range(MAX_NESTED + 1))
def test_equal_destructors_behind_equal_cleanups_keep_the_proof(tmp_path, form, named, length):
    """Only the addresses moved. Without names nothing tells which of the equal functions is which."""
    code = chain(length, FREE)
    assert_proved(behind(tmp_path, code, code, form=form, named=named))


# --- another behaviour, at every depth ----------------------------------------------------------------------

def switch(*order: str) -> list:
    return [('lea_g', 'RAX', 'cookie'), ('switch_jmp', 'RAX', list(order)), ('label', 'one'), ('mov_ri', 'EAX', 1),
            ('ret',), ('label', 'two'), ('mov_ri', 'EAX', 2), ('ret',)]


# Three functions that say where the datum of the switch and the string lies in both builds.
USERS = {f'user_{number}': [('mov_ri', 'ECX', number), ('load_g', 'EAX', 'cookie'), ('add_ri', 'EAX', number),
                            ('ret',)] for number in (101, 102, 103)}
SWAPS = {
    'code': (FREE, [('mov_ri', 'EAX', 5), ('mov_ri', 'ECX', 6), ('ret',)]),
    'import': ([('call_iat', SLOTS, 'a.dll!close'), ('ret',)], [('call_iat', SLOTS, 'a.dll!abort'), ('ret',)]),
    'string': ([('lea_g', 'RAX', 'cookie', 'one'), ('ret',)], [('lea_g', 'RAX', 'cookie', 'two'), ('ret',)]),
    'switch': (switch('one', 'two'), switch('two')),
}
DEPTHS = pytest.mark.parametrize('length', range(MAX_NESTED + 1))


def assert_seen(r, begins: set[int]) -> bool:
    """No proof, unless the rows pair the changed functions, whose own rows then show the change. The addresses
    are those of the changed functions in the older image."""
    shown = [facts for (old, _new), (row, facts) in r.pairs.items() if old in begins]
    if r.facts.proof and shown:
        assert not any(facts.proof for facts in shown)
        return False
    (assert_changed if r.facts.eh == 'differs' else assert_open)(r)
    return True


@DEPTHS
@pytest.mark.parametrize('kind', SWAPS)
def test_a_string_an_import_and_a_switch_that_did_not_change_keep_the_proof(tmp_path, kind, length):
    code = {**chain(length, SWAPS[kind][0]), **USERS}
    assert_proved(behind(tmp_path, code, code))


@DEPTHS
@pytest.mark.parametrize('named', [True, False], ids=['crosswise', 'unpaired'])
@pytest.mark.parametrize('kind', SWAPS)
def test_another_function_at_the_end_of_the_chain_is_seen(tmp_path, kind, named, length):
    """Everything in front of the last function is equal but for addresses."""
    old, new = ({**chain(length, last), **USERS} for last in SWAPS[kind])
    r = behind(tmp_path, old, new, named=named)
    begins = {rva for rva, name in r.names.items() if name in (f'a{length}', f'b{length}')}
    if assert_seen(r, begins) and kind in ('import', 'string'):     # what the equal code uses is known
        assert_changed(r)


@pytest.mark.parametrize('length', range(1, MAX_NESTED))
@pytest.mark.parametrize('kind', ['frame', 'data', 'table', 'no-record', 'uncovered'])
def test_the_last_function_is_unwound_in_another_way(tmp_path, kind, length):
    """Its code is the same. What happens when it raises an exception is not. What its table names lies one
    step deeper."""
    ends = [f'{side}{length}' for side in 'ab']
    code = chain(length, FREE)

    def tables(names, content):
        return lambda at: cleanups(*names)(at) | {name: content(at) for name in ends}
    old, new = {}, {}
    if kind == 'frame':
        new['frames'] = dict.fromkeys(ends, FRAME[:-1] + bytes([0x62]))
    elif kind == 'no-record':
        new['bare'] = tuple(ends)
    elif kind == 'uncovered':                   # code that the analysis did not see, which nothing compares here
        old['after'] = new['after'] = dict.fromkeys(ends, b'\x31\xc0\xc3')
    contents = {'data': (lambda at: word(0x40), lambda at: word(0x48)),
                'table': tuple(lambda at, name=name: guarded(at, clean=name) for name in ('clean', 'clean_2'))}
    if kind not in contents:
        assert_open(behind(tmp_path, code, code, named=False, older=old, newer=new))
    else:
        for label, second, check in (('same', 0, assert_proved),
                                     ('other', 1, assert_open if kind == 'data' else assert_changed)):
            (tmp_path / label).mkdir()
            check(pair(tmp_path / label, tables(('a0', 'b0'), contents[kind][0]),
                       tables(('b0', 'a0'), contents[kind][second]), extra=code, unnamed=(*code,),
                       newer={'shift': 0x40}))


def test_functions_that_call_each_other_are_no_proof(tmp_path):
    code = {'a0': calls('a1'), 'a1': calls('a2'), 'a2': calls('a1'), 'b0': calls('b1'), 'b1': calls('b2'),
            'b2': calls('b1')}
    assert_open(behind(tmp_path, code, code, named=False))


def test_a_function_that_calls_itself_is_the_same_place_in_both(tmp_path):
    code = {'a0': calls('a1'), 'a1': calls('a1'), 'b0': calls('b1'), 'b1': calls('b1')}
    assert_proved(behind(tmp_path, code, code, named=False))


def test_a_chain_beyond_the_limit_is_no_proof(tmp_path):
    code = chain(MAX_NESTED + 1, FREE)
    assert_open(behind(tmp_path, code, code, named=False))


def test_the_work_has_a_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(samecode, 'MAX_WORK', 100)
    code = chain(MAX_NESTED, FREE)
    assert_open(behind(tmp_path, code, code, named=False))


def test_destructors_that_the_rows_pair_crosswise_are_no_change(tmp_path):
    """Two unknown data behind equal code: nothing shows a change, and nothing shows that there is none."""
    code = {'a0': calls('a1'), 'b0': calls('b1'), 'a1': [('load_g', 'EAX', 'cookie'), ('ret',)],
            'b1': [('load_g', 'EAX', 'int'), ('ret',)]}
    assert_open(behind(tmp_path, code, code))


# --- the rule itself ----------------------------------------------------------------------------------------

def test_one_place_in_both_functions_lies_inside_both():
    old, new = (Side(entry, None, Places(entry, size, None)) for entry, size in ((0x1000, 8), (0x2000, 6)))
    places = {(5, 5): True, (5, 4): False, (6, 6): False, (8, 8): False, (-1, -1): False}
    for (a, b), expected in places.items():
        assert inside_both(old, new, 0x1000 + a, 0x2000 + b) is inside_both(new, old, 0x2000 + b, 0x1000 + a) is expected


LOOP = [('label', 'again'), ('sub_ri', 'ECX', 1), ('cmp_ri', 'ECX', 0), ('jcc', 'GE', 'again'), ('ret',)]


def rule(tmp_path, old: list[dict], new: list[dict], pairs=(), unwinding=lambda old, new: Unwinding()) -> SameCode:
    """The only section begins at 1000h, so the addresses below it are the PE header, which does not move."""
    readers = build_reader(tmp_path, 'old', old, sha=OLD_SHA), build_reader(tmp_path, 'new', new, sha=NEW_SHA)
    sections = {'older_sections': ((0x1000, 0x2000),), 'newer_sections': ((0x1000, 0x2000),)}
    return SameCode(TargetMap(*readers, pairs, **sections), unwinding)


def ask(same: SameCode, t: int, u: int, names: str = '') -> str:
    judged, nowhere = same.judge(t, u, None), Side(0, None, Places(0, 0, None))
    return judged if isinstance(judged, str) else same.compare(judged, nowhere, nowhere, names)


def judged(tmp_path, old: list, new: list) -> str:
    """Two functions that nothing pairs."""
    return ask(rule(tmp_path, [function(0x1000, old)], [function(0x1100, new)]), 0x1000, 0x1100)


@pytest.mark.parametrize('items', [LOOP, [('add_ri', 'EAX', 1), ('add_ri', 'EAX', 1), ('ret',)]], ids=['loop', 'line'])
@pytest.mark.parametrize('entry,state', [(0, MAPPED), (1, UNMAPPED)], ids=['same', 'other'])
def test_the_same_code_entered_elsewhere_is_another_function(tmp_path, items, entry, state):
    """`do { } while` became `while`: the bytes, the blocks and the edges are equal."""
    old, new = function(0x1000, items), function(0x1100, items)
    new['rva'] += new['insns'][entry][0]
    assert ask(rule(tmp_path, [old], [new]), old['rva'], new['rva']) == state


def test_a_block_that_begins_at_another_instruction_is_other_code(tmp_path):
    """The padding moved in front of the last PUSH, so the jump that ran it now skips it."""
    def code(*rest):
        return [('cmp_ri', 'ECX', 1), ('jcc', 'Z', 'out'), ('add_ri', 'EAX', 1), *rest, ('ret',)]
    old, new = code(('nop',), ('label', 'out'), ('push', 'RAX')), code(('push', 'RAX'), ('label', 'out'), ('nop',))
    assert [block[1:] for block in function(0x1000, old)['blocks']] == [
        [size, count, [place - 0x100 for place in after], kinds]
        for _, size, count, after, kinds in function(0x1100, new)['blocks']]
    assert judged(tmp_path, old, new) == UNMAPPED
    (tmp_path / 'same').mkdir()
    assert judged(tmp_path / 'same', old, old) == MAPPED


@pytest.mark.parametrize('jump', [[('jcc', 'Z', 'out')],
                                  [('lea_g', 'RAX', 0x200), ('switch_jmp', 'RAX', ['in', 'out']), ('label', 'in')]],
                         ids=['branch', 'switch'])
def test_a_jump_to_another_of_two_equal_instructions_is_other_code(tmp_path, jump):
    """The code key leaves out where the jump goes, and that of a `switch` is in its table alone."""
    def code(first, second):
        return [('cmp_ri', 'ECX', 1), *jump, ('add_ri', 'EAX', 1), *first, ('add_ri', 'EAX', 1), *second,
                ('add_ri', 'EAX', 1), ('ret',)]
    label = [('label', 'out')]
    old, new = code(label, []), code([], label)
    readers = [build_reader(tmp_path, str(k), [function(0x1000, items)], sha=OLD_SHA) for k, items in enumerate((old, new))]
    assert readers[0].functions.get('h1', 0) == readers[1].functions.get('h1', 0)
    assert judged(tmp_path, old, new) == UNMAPPED and judged(tmp_path, old, old) == MAPPED


def test_padding_of_another_length_is_other_code(tmp_path, monkeypatch):
    """The offsets in the exception data would no longer say the same."""
    monkeypatch.setitem(ENCODERS, 'nop_3', lambda rva, resolve: ENCODERS['nop'](rva, resolve) | {
        'raw': b'\x0f\x1f\x00', 'imask': 'ffffff'})
    old, new = ([('mov_ri', 'EAX', 5), (nop,), ('mov_ri', 'ECX', 6), ('ret',)] for nop in ('nop', 'nop_3'))
    assert judged(tmp_path, old, new) == UNMAPPED and judged(tmp_path, new, new) == MAPPED


@pytest.mark.parametrize('place,state', [(5, MAPPED), (10, UNMAPPED)], ids=['same', 'other'])
def test_an_address_in_the_function_itself_counts_with_its_place(tmp_path, place, state):
    old, new = ([('mov_ri', 'EAX', 5), ('mov_ri', 'ECX', 5), ('lea_g', 'RAX', at), ('ret',)]
                for at in (0x1005, 0x1100 + place))
    assert judged(tmp_path, old, new) == state


@pytest.mark.parametrize('second,state', [(('one', None), MAPPED), ((None, 'one'), UNMAPPED), (('two', None), CONFLICT)],
                         ids=['same', 'elsewhere', 'other'])
def test_a_string_counts_with_its_place(tmp_path, second, state):
    old, new = ([('lea_g', 'RAX', 0x200, text) for text in texts] + [('ret',)] for texts in (('one', None), second))
    assert judged(tmp_path, old, new) == state


def test_a_function_without_code_in_the_ir_is_no_proof(tmp_path):
    """The extractor cut both, so their keys are missing on both sides."""
    old, new = ([function(at, [('ret',)]) | dict(truncated=True, raw=None, insns=[], blocks=[], text=[])] for at in (0x1000, 0x1100))
    assert ask(rule(tmp_path, old, new), 0x1000, 0x1100) == UNMAPPED


@pytest.mark.parametrize('located,state', [(True, MAPPED), (False, UNMAPPED)], ids=['located', 'not-located'])
def test_an_address_that_no_byte_holds_is_no_proof(tmp_path, located, state):
    """The ingest did not find the address in the bytes, so the code key does not leave it out."""
    old, new = (function(at, [('lea_g', 'RAX', 0x200), ('ret',)]) for at in (0x1000, 0x1100))
    for side in (old, new):
        side['raw'] = side['raw'] if located else side['raw'][:6] + '00000000' + side['raw'][14:]
    same = rule(tmp_path, [old], [new])
    assert ask(same, 0x1000, 0x1100) == state


def test_a_jump_to_a_function_stands_for_it(tmp_path):
    """One linker put a jump in front of the destructor. The rows pair the two copies crosswise."""
    def copies(base):
        return [function(base + 0x40 * number, FREE) for number in range(2)]
    old = [*copies(0x1000), function(0x1200, [('jmp', 0x1000)], kind='thunk', thunk_target=0x1000)]
    same = rule(tmp_path, old, copies(0x1100), pairs=[(0x1000, 0x1140), (0x1040, 0x1100), (0x1200, 0x1140)])
    assert same.targets.function_state(0x1200, 0x1100) == CONFLICT and ask(same, 0x1200, 0x1100) == MAPPED


def test_an_import_against_a_function_says_nothing(tmp_path):
    """Another way to link the runtime. The rows pair both with something else."""
    stub = function(0x1000, [('jmp_iat', SLOTS, 'a.dll!free')], kind='thunk',
                    imp={'dll': 'a.dll', 'name': 'free', 'ordinal': None})
    old, new = [stub, function(0x1040, FREE)], [function(0x1100, FREE), function(0x1140, FREE)]
    same = rule(tmp_path, old, new, pairs=[(0x1000, 0x1140), (0x1040, 0x1100)])
    assert same.targets.function_state(0x1000, 0x1100) == CONFLICT and ask(same, 0x1000, 0x1100) == UNMAPPED


def test_every_function_of_the_chain_is_judged_with_its_own_tables(tmp_path):
    """`x` are the tables of the function that is asked for. What others name is compared as well, but not
    twice for the function that they belong to."""
    images = [[function(base, [('call', base + 0x40), ('call', base + 0x80), ('ret',)]), function(base + 0x40, FREE),
               function(base + 0x80, FREE), *(function(base + 0xc0 + 0x20 * k, [('mov_ri', 'EAX', 5), ('ret',)])
                                              for k in range(2))] for base in (0x1000, 0x1200)]

    def tables(names, *found):
        return Unwinding(names, lambda: found)
    funclet = (0x10c0, 0x12c0)
    for label, found, state in (
            ('none', {}, MAPPED), ('own', {0: tables('x', CONFLICT)}, MAPPED),
            ('unknown', {0x80: None}, UNMAPPED), ('nested', {0x40: tables('y', MAPPED)}, MAPPED),
            ('other', {0x40: tables('y', MAPPED, CONFLICT, UNMAPPED)}, CONFLICT),
            ('open', {0x40: tables('y', MAPPED, UNMAPPED)}, UNMAPPED),
            ('asker', {0x40: tables('x', CONFLICT)}, CONFLICT),
            ('of-the-caller', {0: tables('y', MAPPED), 0x40: tables('y', CONFLICT)}, MAPPED),
            ('funclet', {0x40: tables('y', funclet), 0xc0: tables('y', funclet)}, MAPPED),
            ('foreign', {0x40: tables('y', funclet), 0xc0: tables('z', CONFLICT)}, CONFLICT),
            ('cycle', {0x40: tables('y', funclet), 0xc0: tables('z', (0x1040, 0x1240))}, UNMAPPED)):
        (tmp_path / label).mkdir()
        same = rule(tmp_path / label, *images,
                    unwinding=lambda old, new, found=found: found.get(old.rva - 0x1000, Unwinding()))
        assert ask(same, 0x1000, 0x1200, 'x') == state, label


def test_an_answer_holds_for_its_depth_and_its_tables_only(tmp_path):
    """The same two functions are asked about from other places, with other tables."""
    images = [[function(base + 0x20 * k, [('call', base + 0x20 * (k + 1)), ('ret',)]) for k in range(MAX_NESTED + 1)]
              + [function(base + 0x20 * (MAX_NESTED + 1), FREE)] for base in (0x1000, 0x1200)]
    same = rule(tmp_path, *images, unwinding=lambda old, new: Unwinding('x', lambda: (CONFLICT,))
                if old.rva == images[0][-1]['rva'] else Unwinding())
    first, second, *_, last = zip(*([record['rva'] for record in image] for image in images), strict=True)
    assert [ask(same, *each, 'x') for each in (first, second, last)] == [UNMAPPED, CONFLICT, MAPPED]
    assert ask(same, *last, 'z') == CONFLICT


def test_two_tables_are_one_when_they_name_the_same_addresses():
    """Then what they name is compared once. An object that they destroy belongs to it."""
    def tables(targets, data):
        return _Cxx(3, 'aa', 'bb', targets, [], data)
    one, moved = tables([0x1000], [0x4000]), tables([0x1100], [0x4100])
    assert _names(one, moved) == _names(tables([0x1000], [0x4000]), moved) != ''
    assert _names(tables([], []), tables([], [])) == ''
    assert len({_names(one, moved), _names(tables([0x1000], [0x4010]), moved), _names(one, tables([0x1100], [])),
                _names(tables([0x1010], [0x4000]), moved), _names(one, tables([0x1110], [0x4100]))}) == 5


def test_each_pair_is_compared_once_at_every_depth(tmp_path, monkeypatch):
    """Every function calls all functions of the next depth, so there are 6 ** 4 ways through them."""
    width, base = 6, {}

    def place(side, depth, number):
        return base[side] + 0x40 * (width * depth + number)
    base |= {0: 0x1000, 1: 0x1100}
    images = [[function(place(side, depth, number), [
        *[('call', place(side, depth + 1, k)) for k in range(width) if depth < MAX_NESTED], ('ret',)])
        for depth in range(MAX_NESTED + 1) for number in range(width)] for side in (0, 1)]
    same = rule(tmp_path, *images)
    read, plain = [], IrReader.refs
    monkeypatch.setattr(IrReader, 'refs', lambda self, fid: read.append(fid) or plain(self, fid))
    assert {ask(same, place(0, 0, a), place(1, 0, b)) for a in range(width)
            for b in range(width)} == {MAPPED}
    # every pair of the first depth, and behind it the functions with the same number
    assert len(read) == 2 * (width * width + MAX_NESTED * width)
