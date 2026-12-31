"""What a result shows is found again, and a word after any control or format character is a word (WB1
section 6, 7). Invented text."""
from __future__ import annotations

import re

import pytest
from search_builders import RUN, make_service
from test_search_cut_text import ask, raw_service

from patchtrace.models import AnalystAnnotation, FunctionMatch, FunctionRecord
from patchtrace.search import expand
from patchtrace.search import service as service_module
from patchtrace.search.contracts import SearchRequest
from patchtrace.search.normalize import sanitize_text
from patchtrace.search.query import parse_query
from patchtrace.search.service import SearchService
from patchtrace.search.view_model import panel_state, row_view

RAW = ('reading\rwriting', 'Name:\tValue', 'usage:\t%s [options]', '\tInvalidHeader\r', 'a\t\tb c', 'head\t!\ttail',
       'page\x0cBreak', 'esc\x1bTitle', 'zero\u200bWidth', 'first\nSecond', r'C:\new\test',
       'Error opening file\nC:\\temp\\upd.log', 'left\tright\\nend', 'Name:\\tValue', r'at \x41bc\tdef',
       'inner\ue000wall\x1emark\\tdone')  # the characters that stand between two copies in the index


def test_each_shown_title_and_snippet_finds_its_row_again(tmp_path):
    service = raw_service(tmp_path, *RAW)
    for text in ('size\tOverflowGuard was added', 'OverflowGuard is new\nSee C:\\temp\\log.txt'):
        service.project.annotations.append(AnalystAnnotation(target_id='m-mod', kind='note', text=text))
    search = SearchService(service, tmp_path / 'cache')
    hits = [h for kind in ('kind:string', 'OverflowGuard') for h in search.search(SearchRequest(plan=parse_query(kind))).hits]
    checked = 0
    for hit in hits:
        for shown in {hit.evidence[0].title, hit.evidence[0].snippet, row_view(hit).cells[2]}:
            for query in (shown, f'"{shown}"'):
                result = search.search(SearchRequest(plan=parse_query(query)))
                assert hit.hit_id in [h.hit_id for h in result.hits], (query, result.status)
                checked += 1
    assert checked > 2 * len(RAW)


UNIT = re.compile(r'\\(?:[ntr]|x[0-9a-f]{2}|u[0-9a-f]{4})|[^\W_]+|.')


def pieces(shown):
    """The parts of a shown text that hold an escape and are not cut inside a word or an escape."""
    units = UNIT.findall(shown)
    parts = {''.join(units[a:b]) for a in range(len(units)) for b in range(a + 1, min(a + 6, len(units)) + 1)}
    return sorted(p for p in parts if re.search(r'\\[ntrxu]', p))


def test_each_piece_of_a_shown_text_that_holds_an_escape_finds_it(tmp_path):
    """Also a piece that starts directly after an escape."""
    lines = ('one\nName:\tValue', 'a\tb x41\tc\r\nd', r'-q\tQuiet x1b\r\nTrail\ner', 'C:\\new\\t\x1b[0m\tend', '\u200b\x0cGap\nend',
             'Log:\t%s\\u000aAdded by')
    service = raw_service(tmp_path, *lines)
    service.project.matches[0].newer[0].code = (
        'int FormatLine(int v) {\n    puts("\\nOddWord\\tdone\\n");\n    return PlainWord(v);\n}')
    search = SearchService(service, tmp_path / 'cache')
    shown = [h for h in search.search(SearchRequest(plan=parse_query('kind:string'))).hits
             if '\\' in h.evidence[0].title and 'Contoso' not in h.evidence[0].title]
    assert len(shown) == len(lines)
    checked = 0
    for title, hit in [(h.evidence[0].title, h.hit_id) for h in shown]:
        for piece in pieces(title):
            result = search.search(SearchRequest(plan=parse_query(f'"{piece}"')))
            assert hit in [h.hit_id for h in result.hits], (title, piece)
            checked += 1
    for piece in pieces(r'puts(\nOddWord\tdone\n);'):
        assert 'code' in [e.kind for h in search.search(SearchRequest(plan=parse_query(f'"{piece}"'))).hits
                          for e in h.evidence], piece
    assert checked > 100


@pytest.mark.parametrize('query, title', [
    ('writing', r'reading\rwriting'), ('Break', r'page\x0cBreak'), ('Title', r'esc\x1bTitle'),
    ('Width', r'zero\u200bWidth'), ('wall', r'inner\ue000wall\x1emark\tdone'),
    ('done', r'inner\ue000wall\x1emark\tdone'),
    ('"page Break"', r'page\x0cBreak'), ('"zero Width"', r'zero\u200bWidth'),
])
def test_a_word_after_any_control_or_format_character_is_found_and_shown_escaped(tmp_path, query, title):
    result, _ = ask(raw_service(tmp_path, *RAW), tmp_path, query)
    assert result.status == 'ok', query
    [row] = [e for hit in result.hits for e in hit.evidence]
    assert (row.title, row.snippet) == (title, title) and row.spans


def test_a_word_after_a_written_control_escape_is_found(tmp_path):
    result, _ = ask(raw_service(tmp_path, r'red\x1bAlert', r'pad\u200bGap'), tmp_path, 'Alert')
    assert result.status == 'ok' and r'red\x1bAlert' in result.hits[0].evidence[0].snippet


def test_the_shown_snippet_of_a_code_result_finds_it_again(tmp_path):
    service = make_service(tmp_path / 'project')
    tabbed = "int FormatLine(int v) {\n\tif (v == '\\n') {\n\t\treturn OddWord(v);\n\t}\n}"
    spaced = 'int FormatLine(int v) {\n    if (v)\n        return PlainWord(v);\n}'
    service.project.matches[0].newer[0].code, service.project.matches[0].older[0].code = tabbed, spaced
    for word in ('OddWord', 'PlainWord'):
        result, _ = ask(service, tmp_path, word)
        [snippet] = [e.snippet for hit in result.hits for e in hit.evidence if e.kind == 'code']
        again, _ = ask(service, tmp_path, f'"{snippet}"')
        assert [h.hit_id for h in again.hits] == [h.hit_id for h in result.hits], snippet


# --- an escape in the query is the text that was typed ---------------------------------------------------

PATHS = (r'Microsoft\Windows\CurrentVersion\Run', r'%SystemRoot%\temp\upd.log', r'SOFTWARE\Windows NT\Now')
NAMES = ('IsEmpty', 'QueueEmpty', 'TimerTick', 'UnlockFrame', 'EwesTotal')


def path_service(tmp_path):
    service = raw_service(tmp_path, *PATHS, 'the ewe is here')
    for n, name in enumerate(NAMES):
        code = f'int {name}(int t) {{ return list.empty(t) + un + ew; }}'
        record = FunctionRecord(id=f'fx-{n}', artifact_id='art-newer', run_id=RUN, name=name,
                                address=f'14000{n}a00', address_space='virtual', code=code)
        service.project.matches.append(FunctionMatch(id=f'mx-{n}', run_id=RUN, category='added',
                                                     newer=[record]))
    return service


@pytest.mark.parametrize('mode', ['auto', 'words', 'prefix'])
@pytest.mark.parametrize('query, title', [(r'\temp', PATHS[1]), (r'\run', PATHS[0]), (r'\Run', PATHS[0]),
                                          (r'\nt', PATHS[2]), (r'%SystemRoot%\temp', PATHS[1])])
def test_a_path_part_that_starts_like_an_escape_is_searched_as_typed(tmp_path, query, title, mode):
    service = path_service(tmp_path)
    plan = parse_query(query, mode=mode)
    result = SearchService(service, tmp_path / 'cache').search(SearchRequest(plan=plan))
    assert [e.title for hit in result.hits for e in hit.evidence] == [title]


def test_an_excluded_path_part_removes_only_what_was_typed(tmp_path):
    result, _ = ask(path_service(tmp_path), tmp_path, r'ewe -\new')
    assert [e.title for hit in result.hits for e in hit.evidence if e.kind == 'string'] == ['the ewe is here']
    other = tmp_path / 'other'
    result, _ = ask(raw_service(other, 'Name:\tValue', 'Name: Value'), other, r'Name -Name:\tValue')
    assert [e.title for hit in result.hits for e in hit.evidence] == ['Name: Value']


def test_both_texts_that_are_shown_alike_are_found(tmp_path):
    """A real tab and a written one look the same in a result, so the text is both of them."""
    result, _ = ask(raw_service(tmp_path, 'Name:\tValue', r'Name:\tValue'), tmp_path, r'Name:\tValue')
    assert [e.title for hit in result.hits for e in hit.evidence] == [r'Name:\tValue'] * 2


# --- a word without a backslash is a word of the text, not of the way a result writes it ----------------

LINES = ('Usage:\nopen the device first', 'Info:\nevery entry was read', 'list\nat offset 5', 'Failed.\nThis file is locked',
         'a table\nas text', 'size\there', 'left\rever')


def titles(result, kind='string'):
    return [e.title for hit in result.hits for e in hit.evidence if e.kind == kind]


@pytest.mark.parametrize('query', ['nop', 'nopen', 'never', 'nat', 'nt', 'nas', 'nthis', 'ther', 'rever', '"nThis file"',
                                   'usage nop'])
def test_the_letter_of_an_escape_does_not_join_the_next_word(tmp_path, query):
    result, _ = ask(raw_service(tmp_path, *LINES), tmp_path, query)
    assert (result.status, result.hits) == ('no-results', ())


@pytest.mark.parametrize('query, title', [
    ('offset -nat', r'list\nat offset 5'), ('device -nopen', r'Usage:\nopen the device first'),
    ('entry -nevery', r'Info:\nevery entry was read'), ('locked -nthis', r'Failed.\nThis file is locked'),
    ('size -there', r'size\there'),
])
def test_an_exclusion_keeps_a_text_without_the_word(tmp_path, query, title):
    result, _ = ask(raw_service(tmp_path, *LINES), tmp_path, query)
    assert titles(result) == [title]


def test_words_of_notes_findings_and_code_are_those_of_the_text(tmp_path):
    service = make_service(tmp_path / 'project')
    service.project.annotations.append(AnalystAnnotation(
        target_id='m-mod', kind='note', text='Overflow in the parser.\nOrder of the checks changed.\nAnd a length test.'))
    service.project.interpretations[0].findings[0].summary = 'Bounds check\nUpper limit is new'
    service.project.matches[0].newer[0].code = 'int FormatLine(int v) {\n\tif (v) {\n\t\treturn OddWord(v);\n\t}\n}'
    for query in ('nor', 'norder', 'nand', 'nupper', 'tif', 'treturn', 'tret'):
        assert ask(service, tmp_path, query)[0].status == 'no-results', query
    for word, joined in (('overflow', 'norder'), ('upper', 'nupper'), ('OddWord', 'treturn')):
        found, kept = (ask(service, tmp_path, query)[0].total for query in (word, f'{word} -{joined}'))
        assert found == kept > 0, joined


def test_every_joined_word_over_real_separators_has_only_true_results(tmp_path):
    """Each pair of words with each real separator: a query finds a string only when a word of it starts so."""
    words = ('open', 'every', 'at', 'This', 'use', 'eturn')
    rows = {f'{a}{gap}{b}{n}': (a, f'{b}{n}') for n, gap in enumerate(('\n', '\t', '\r', '\r\n', '\n\n', ' '))
            for a in words for b in words}
    search = SearchService(raw_service(tmp_path, *rows), tmp_path / 'cache')
    for query in [letter + word[:size] for letter in ('n', 't', 'r', 'rn', 'nn') for word in words for size in (1, 2, 9)]:
        if len(query) < 2:
            continue
        result = search.search(SearchRequest(plan=parse_query(f'{query} kind:string'), limit=200))
        true = sum(any(w.casefold().startswith(query.casefold()) for w in held) for held in rows.values())
        assert len([t for t in titles(result) if t[0] in 'oeaTu']) == true, query


@pytest.mark.parametrize('mode', ['auto', 'words', 'prefix'])
def test_the_code_of_a_control_character_that_a_result_shows_is_a_word(tmp_path, mode):
    service = raw_service(tmp_path, '\x1b[0m reset', 'esc\x1bTitle', 'zero\u200bWidth', 'plain Title')
    service.project.matches[0].newer[0].code = 'int FormatLine(int v) {\n    puts("a\x1bTone");\n}'
    search = SearchService(service, tmp_path / 'cache')

    def run(query):
        return search.search(SearchRequest(plan=parse_query(query, mode=mode)))

    for query in ('x1b', r'\x1b'):
        assert sorted(titles(run(query))) == [r'\x1b[0m reset', r'esc\x1bTitle'], query
        [code] = [e for hit in run(query).hits for e in hit.evidence if e.kind == 'code']
        assert r'puts("a\x1bTone")' in code.snippet and not set(code.snippet) & set('\x1f\ue000\ue001')
        assert {code.snippet[a:b] for a, b in code.spans} <= {r'\x1b', r'\x1bTone'}, query
    assert titles(run('u200b')) == [r'zero\u200bWidth']
    assert titles(run('x1b[0m')) == [r'\x1b[0m reset']
    assert titles(run('Title -x1b')) == titles(run(r'Title -\x1b')) == ['plain Title']


@pytest.mark.parametrize('query, title', [
    ('one -able', r'\\server\new\table one'), ('server -ew', r'\\server\new\table one'),
    ('native -able', r'C:\table\native'), ('done -Alert', r'red\x1bAlert done'),
])
def test_an_exclusion_does_not_read_a_path_part_as_an_escape(tmp_path, query, title):
    service = raw_service(tmp_path, r'\\server\new\table one', r'C:\table\native', r'red\x1bAlert done')
    assert titles(ask(service, tmp_path, query)[0]) == [title]


def test_a_text_that_holds_the_word_comes_before_one_that_only_shows_it(tmp_path):
    lines = [f'line {n}\nT one' for n in range(60)]
    service = raw_service(tmp_path, *lines, r'SOFTWARE\Windows NT\Now and a long text after the path that was typed')
    for query in (r'\nt', r'\NT'):
        result, _ = ask(service, tmp_path, query)
        assert titles(result)[0].startswith(r'SOFTWARE\Windows NT') and result.total == 61, query


def test_other_readings_of_a_text_do_not_move_it_down(tmp_path):
    """bm25 counts the words of all columns: a text that is stored in three of them ranked as three times as long."""
    longer = [f'cannot create a new temporary file number {n} because the volume is full' for n in range(60)]
    lines = [f'Create of part{n} failed for this device{end}' for n in range(60) for end in ('', '\n')]
    path = r'C:\Windows\temp\setup.log'
    service = raw_service(tmp_path, path, *longer, *lines, *(f'{line} as it did before' for line in lines[::2]))
    for query in ('temp', r'\temp'):
        assert titles(ask(service, tmp_path, query)[0])[0] == path, query
    first = titles(ask(service, tmp_path, 'failed')[0])
    assert len(first) == 50 and not any(title.endswith('before') for title in first)
    assert 15 <= sum(title.endswith(r'\n') for title in first) <= 35


def test_a_word_after_a_written_escape_is_ranked_by_that_reading(tmp_path):
    service = raw_service(tmp_path, r'%s\nready now', 'x\nready', *(f'not ready at {n}' for n in range(5)))
    result, _ = ask(service, tmp_path, 'ready')
    assert result.total == 7 and r'%s\nready now' in titles(result)


def test_other_readings_of_code_do_not_make_it_rank_as_longer_code(tmp_path):
    """The code with escapes is the shorter one, but with its readings the index holds more words of it."""
    service = make_service(tmp_path / 'project')
    printed = 'puts("' + ''.join(f'\\nword{n}\\tis' for n in range(12)) + '"); return OddWord(v);'
    plain = ' '.join(f'step{n}(v);' for n in range(15)) + ' return OddWord(v);'
    service.project.matches[0].newer[0].code, service.project.matches[0].older[0].code = printed, plain
    search = SearchService(service, tmp_path / 'cache')
    search.build()
    run = search._run(search.build_request(), None)
    try:
        reader = service_module._Reader(run.segment('fn'), parse_query('OddWord'),
                                        expand.PairIndex.build(service.project, None), search.limits)
        found = {c.side: c.bm25 for c in reader.candidates() if c.table == 'fts_code'}
    finally:
        run.close()
    assert found['newer'] < found['older'] < 0           # the smaller value is the better one


# --- a path part that starts like an escape, beside texts that only show the escape ----------------------

NOTE = 'Reviewed on Windows.\nThe return value changed.\n\tEmployee names are checked.'


@pytest.mark.parametrize('query, title', [(r'\nt', PATHS[2]), (r'\NT', PATHS[2]), (r'Windows \nt', PATHS[2]),
                                          (r'\temp', PATHS[1]), (r'\Temp', PATHS[1]),
                                          ('\\nt\\', PATHS[2]), (r'\\nt', PATHS[2]), (r'..\temp', PATHS[1])])
def test_a_typed_path_part_does_not_bring_the_texts_that_show_a_line_break_or_a_tab(tmp_path, query, title):
    service = raw_service(tmp_path, *PATHS, 'Failed.\nThis file is locked', 'size\tEmphasis')
    service.project.annotations.append(AnalystAnnotation(target_id='m-mod', kind='note', text=NOTE))
    result, _ = ask(service, tmp_path, query)
    assert [e.title for hit in result.hits for e in hit.evidence] == [title]


def test_a_star_the_whole_word_or_four_letters_find_the_text_after_a_shown_line_break(tmp_path):
    locked = 'Failed.\nThis file is locked'
    service = raw_service(tmp_path, *PATHS, locked, 'Name:\tValue', '\tHead:\tTail', '\r\nTrail',
                          '\tExport Table')
    service.project.annotations.append(AnalystAnnotation(target_id='m-mod', kind='note', text=NOTE))
    result, _ = ask(service, tmp_path, r'\nth')
    assert (result.status, result.hits) == ('no-results', ())
    assert (r'also matches as a prefix; in text where \n is shown for a real line break, type "\nth*" to find longer words'
            in result.interpreted_as)
    way_out = r'In text where \n is shown for a real line break, type "\nth*" to find longer words.'
    for query in (r'\nth', r'\nth kind:note', r'\nth side:newer', r'\nth -foo', f'{"z" * 85} \\nth'):
        result, _ = ask(service, tmp_path, query)
        text = panel_state(has_project=True, query=query, result=result).text
        assert not result.hits and text.endswith(f'absent from the binary. {way_out}'), query
    partial = result.model_copy(update={'status': 'partial', 'coverage': (
        result.coverage[0].model_copy(update={'status': 'building'}), *result.coverage[1:])})
    assert panel_state(has_project=True, query=query, result=partial).text.endswith(f' is building. {way_out}')
    other, _ = ask(service, tmp_path, r'zz \nthx9 \zz')
    assert other.status == 'no-results' and 'type' not in panel_state(has_project=True, query=r'zz', result=other).text
    for query, title in ((r'\nThis', sanitize_text(locked, 200)), (r'\nth*', sanitize_text(locked, 200)),
                         (r'Name:\tVal', r'Name:\tValue'), (r'\tHead:\tTa', r'\tHead:\tTail'),
                         (r'\r\nTra', r'\r\nTrail'), (r'\tExpo', r'\tExport Table')):
        result, _ = ask(service, tmp_path, query)
        assert titles(result) == [title] and 'is shown for' not in result.interpreted_as, query
    assert 'note' in [e.kind for h in ask(service, tmp_path, r'\nth*')[0].hits for e in h.evidence]


# --- a path part beside a shown escape --------------------------------------------------------------------

MIXED = ('Policy:\tSystem\\uac\\level', 'Profile:\tC:\\Users\\Public', 'Root:\t%SystemRoot%\\xcopy.exe',
         'Key:\tSYSTEM\\Setup\\Upgrade\\NetDriver', 'Drive:\tD:\\u', 'List:\r\n\tC:\\new\\Temp\\run.log',
         'reset\x1b[0m now', 'NT\U000e0041Up now', 'Log:\t%s\\u000aAdded by', 'end\U0010fffd',
         'Path:\tD:\\New\\Temp\\Run\\Net\\Tools\\Reports', 'Tag\U000e0041A\U000e0042B\tSYSTEM\\NetDriver\\Run')


@pytest.mark.parametrize('query, mode, row', [
    (r'Policy:\tSystem\u', 'auto', 0), (r'Policy:\tSystem\uac', 'auto', 0),
    (r'Policy:\tSystem\uac', 'words', 0), (r'Policy:\tSystem\uac', 'prefix', 0),
    (r'"Policy:\tSystem\uac"', 'auto', 0), (r'Policy:\tSYSTEM\UAC', 'auto', 0),
    (r'Profile:\tC:\U', 'auto', 1), (r'profile:\tc:\users\public', 'auto', 1),
    (r'Root:\t%SystemRoot%\xc', 'auto', 2), (r'"Drive:\tD:\u"', 'auto', 4), (r'"Drive:\tD:\u"', 'words', 4),
    (r'key:\tsystem\setup\upgrade\netdriver', 'auto', 3),
    (r'"key:\tsystem\setup\upgrade\netdriver"', 'words', 3),
    (r'KEY:\TSYSTEM\SETUP\UPGRADE\NETDRIVER', 'auto', 3), (r'\tc:\NEW\temp', 'auto', 5),
    (r'"C:\New\temp\Run.log"', 'auto', 5), (r'List:\r\n\tC:\new\Temp\run.log', 'auto', 5),
    (r'reset\x', 'auto', 6), (r'reset\x1', 'auto', 6), (r'reset\x1b[0', 'auto', 6), ('X1B', 'auto', 6),
    (r'NT\U000e0041Up', 'auto', 7), (r'NT\U000E0041Up', 'auto', 7), (r'"nt\u000e0041up"', 'auto', 7),
    (r'NT\U000E00', 'auto', 7), (r'NT\u000e0', 'auto', 7), (r'nt\u000e004', 'prefix', 7), (r'end\U0010FF', 'auto', 9),
    (r'path:\td:\new\temp\run\net\tools\reports', 'auto', 10), (r'"path:\td:\NEW\temp\run"', 'words', 10),
    (r'tag\u000e0041a\u000e0042b\tsystem\netdriver\run', 'auto', 11),
    (r'"Log:\t%s\u000aAdded by"', 'auto', 8), (r'Log:\t%s\u000aAdd', 'auto', 8), (r'LOG:\T%S\U000AADDED', 'auto', 8),
])
def test_a_path_part_beside_a_shown_escape_is_found_as_typed(tmp_path, query, mode, row):
    service = raw_service(tmp_path, *MIXED)
    plan = parse_query(query, mode=mode)
    result = SearchService(service, tmp_path / 'cache').search(SearchRequest(plan=plan))
    assert titles(result) == [sanitize_text(MIXED[row], 200)]


def test_an_exclusion_removes_a_path_part_beside_a_shown_escape_in_any_letter_case(tmp_path):
    service = raw_service(tmp_path, *MIXED)
    assert len(titles(ask(service, tmp_path, 'Key')[0])) == 1
    assert not titles(ask(service, tmp_path, r'Key -key:\tsystem\setup\upgrade\netdriver')[0])


def test_a_filter_on_the_kind_does_not_make_the_search_walk_all_documents(tmp_path):
    search = SearchService(make_service(tmp_path / 'project'), tmp_path / 'cache')
    search.build()
    run = search._run(search.build_request(), None)
    segment, plans, seen = run.segment('fn'), [], []
    try:
        for mode in ('auto', 'words', 'similar'):
            reader = service_module._Reader(segment, parse_query('Format* kind:function side:newer', mode=mode),
                                            expand.PairIndex.build(search.service.project, None), search.limits)
            segment.conn.set_trace_callback(seen.append)
            assert reader.candidates()
            segment.conn.set_trace_callback(None)
        for sql in seen:
            if ' MATCH ' in sql:
                plans.append([row[3] for row in segment.conn.execute(f'EXPLAIN QUERY PLAN {sql}')])
    finally:
        run.close()
    assert plans
    for plan in plans:
        steps = [step for step in plan if 'VIRTUAL TABLE' in step or 'USING' in step]
        assert 'VIRTUAL TABLE' in steps[0] and len(steps) == 2, plan
