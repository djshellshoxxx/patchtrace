"""Every sentence under a search result is true for every combination of rows (SPEC-31-B B6.1).

SYNTHETIC data; offline. The oracle reads the authored facts, never a lookup: each printed line must have a
form it knows, and what that form claims must hold for the documents that were written. A new or reworded
sentence fails until its claim is stated here."""
from __future__ import annotations

import copy
import json
import re
import ssl  # noqa: F401  # loaded before no_sockets replaces socket.socket
from itertools import product as combinations
from pathlib import Path

import kbc_helpers as h
import pytest
from kbc_conflict_support import PLAIN_PRODUCTS, csaf, cvrf, doc, index_of, scope_id, service_of
from kbc_k1_support import NOW, no_sockets  # noqa: F401
from test_kbc_cli import BANNED

from patchtrace.kbcorrelation import service as svc
from patchtrace.kbcorrelation.sources.importer import import_bytes
from patchtrace.kbcorrelation.store import KbcStoreError, WorkspaceStore

pytestmark = pytest.mark.usefixtures('no_sockets')
CLIENT, ARM = h.PRODUCT_CLIENT, h.PRODUCT_ARM
NAMES = {p['product_id']: p['name'] for p in PLAIN_PRODUCTS}
STATES = ('fix', 'disputed', 'superseded', 'mention', 'none')
VARIANTS = ('plain', 'split', 'replaced-here', 'replaced-elsewhere')
CHOOSE = 'Choose the product and architecture of the files you are analyzing.'
UPDATES = 'That does not mean it has no security updates'


class Facts:
    """What the authored documents state. ``current``: rows of the newest month revision; ``older``: rows of
    the one it replaced; ``negative``: "not affected" in another month; ``newer``: (newer KB, replaced KB,
    product)."""

    def __init__(self):
        self.current, self.older, self.mentions = set(), set(), set()
        self.negative, self.newer, self.cves = set(), set(), set()

    def put(self, state, kb, cve, product):
        self.cves.add(cve)
        if state in ('fix', 'disputed'):
            self.current.add((kb, cve, product))
        if state == 'disputed':
            self.negative.add((cve, product))
        if state in ('superseded', 'mention'):
            (self.older if state == 'superseded' else self.mentions).add((kb, cve, product))

    def _month(self, fixes, notes, **kw):
        found = []
        for cve in sorted(self.cves):
            items = []
            for kb, _cve, product in sorted(r for r in fixes if r[1] == cve):
                replaced = sorted(old for new, old, at in self.newer if (new, at) == (kb, product))
                items.append({**h.remediation(2, kb, [product]), 'supersedes': replaced})
            items += [h.remediation(5, f'Known issue {kb}', [product])
                      for kb, _cve, product in sorted(r for r in notes if r[1] == cve)]
            found.append(h.vulnerability(cve, 'Synthetic', remediations=items))
        return {**cvrf([], **kw), 'vulnerabilities': found}

    def documents(self):
        status = {cve: [p for c, p in sorted(self.negative) if c == cve] for cve, _p in sorted(self.negative)}
        negatives = [h.vulnerability(cve, 'Synthetic', product_statuses={'Not affected': products})
                     for cve, products in status.items()]
        return (self._month(self.older, (), released='2099-02-10'), self._month(self.current, self.mentions),
                {**cvrf([], month='2099-Mar', released='2099-03-13'), 'vulnerabilities': negatives})

    # ---------------------------------------------------------------- the oracle

    def of(self, rows, lead, products=None):
        return {r for r in rows if lead in r[:2] and (products is None or r[2] in products)}

    def disputed(self, rows):
        return {r for r in rows if r[1:] in self.negative}

    def any_row(self, lead, products=None):
        return self.of(self.current | self.older | self.mentions, lead, products)

    def replaced(self, lead, products=None):
        return {r for r in self.newer if r[1] == lead and (products is None or r[2] in products)}

    def _row_line_holds(self, line, lead, here):
        """None when ``line`` is not one of the lines that show a row."""
        current = self.of(self.current, lead, here)
        if row := re.fullmatch(r'(Disputed: )?(KB\d+)  (CVE-[\d-]+)  (.+?)  \S.*', line):
            held, kb, cve, name = row.groups()
            stated = {r for r in current if (r[0], r[1], NAMES[r[2]]) == (kb, cve, name)}
            return bool(stated) and bool(self.disputed(stated)) == bool(held)
        if note := re.fullmatch(r'Mentioned only: (CVE-[\d-]+) \(advisory text, not a remediation\)', line):
            return note[1] in {r[1] for r in self.of(self.mentions, lead, here)}
        if by := re.fullmatch(r'SUPERSEDED_BY: (KB\d+) \(vendor-stated\)  (.+)', line):
            return (by[1], by[2]) in {(new, NAMES[at]) for new, _old, at in self.replaced(lead, here)}
        if by := re.fullmatch(r'(KB\d+) supersedes (KB\d+) \(vendor-stated\)  (.+)', line):
            return by.groups() in {(new, old, NAMES[at]) for new, old, at in self.newer}
        other = line.startswith(('Checked ', 'SOURCE_STATUS_CONFLICT: '))  # tested where they are produced
        return True if other else None

    def holds(self, line, lead, product):
        """Whether the documents bear out what ``line`` claims; False for a sentence without a known form."""
        here = None if product is None else {product}
        if (shown := self._row_line_holds(line, lead, here)) is not None:
            return shown
        others = set(NAMES) - {product}
        every, current = self.of(self.current, lead), self.of(self.current, lead, here)
        elsewhere = self.of(self.current, lead, others)
        fixed, fixed_elsewhere = every - self.disputed(every), elsewhere - self.disputed(elsewhere)
        where = '' if product is None else f' for {NAMES[product]}'
        no_fix = f'In the documents checked, {lead} has no current fix row{where} that could be used'
        only = f'In the documents checked, {lead} has a usable current fix row'
        claims = {
            f'This update applies to several products. {CHOOSE}':
                lead.startswith('KB') and len({r[2] for r in fixed}) > 1,
            f'Several products are listed for this search. {CHOOSE}':
                len({r[2] for r in self.any_row(lead)}) > 1,
            f'{only} for other products only.':
                lead.startswith('CVE') and bool(fixed_elsewhere) and not current,
            f'Rows for other products are left out of the leads{where}.': bool(product and fixed_elsewhere),
            f'Every current fix row for {lead} in the documents checked is disputed. The statements '
            'contradict each other, so no row is presented as a fix.': bool(every) and not fixed,
            'Every current fix row for other products is disputed.': bool(elsewhere) and not fixed_elsewhere,
            f'{no_fix}. {UPDATES}.': not current,
            f'{no_fix}; they name it as an update that a newer one supersedes. {UPDATES}.':
                not current and bool(self.replaced(lead, here)),
            f'{lead} was not found in the documents checked. {UPDATES}; these documents do not list it in a '
            'row that could be used.':
                not self.any_row(lead) and not self.replaced(lead) and lead not in self.cves}
        if named := re.fullmatch(rf'{only} for (CVE\S+(?:, CVE\S+)*) for other products only\. This '
                                 r'search did not look for other KBs\.', line):
            cves = set(named[1].split(', '))
            return cves == {r[1] for r in fixed_elsewhere} - {r[1] for r in current}
        return claims.get(line, False)

    def unsaid(self, text, lead, product):
        """What a reader of a result without a fix must still be told, or None when nothing is missing."""
        current = self.of(self.current, lead, None if product is None else {product})
        elsewhere = self.of(self.current, lead, set(NAMES) - {product})
        if current - self.disputed(current):
            return None
        if elsewhere - self.disputed(elsewhere):
            return None if 'other products' in text else 'that other products have a fix row'
        if (current or elsewhere) and ' is disputed.' not in text:
            return 'that the fix rows are disputed'
        answered = re.search('no current fix row|was not found|Every current fix row', text)
        return None if answered else 'that there is no fix'


def authored():
    """One corpus with every cell: the state of one product x the state of another x a variant. Each cell has
    its own KB and CVE and, but for "plain", a second CVE."""
    facts, cells = Facts(), {}
    for n, (here, there, variant) in enumerate(combinations(STATES, STATES, VARIANTS)):
        kb, other_kb, cve, second = f'KB52{n:05d}', f'KB53{n:05d}', f'CVE-2099-4{n:04d}', f'CVE-2099-5{n:04d}'
        facts.put(here, kb, cve, CLIENT)
        facts.put(there, kb, cve, ARM)
        if variant == 'split':  # this KB fixes the second CVE for one product, another KB for the other
            facts.put('fix', kb, second, ARM)
            facts.put('fix', other_kb, second, CLIENT)
        elif variant != 'plain':
            at = CLIENT if variant == 'replaced-here' else ARM
            facts.put('fix', other_kb, second, at)
            facts.newer.add((other_kb, kb, at))
        cells[here, there, variant] = kb, cve, second
    return facts, cells


FACTS, CELLS = authored()
DOCUMENTS = tuple(doc(value) for value in FACTS.documents())
INDEX = index_of(*DOCUMENTS)
SCOPES = {p: scope_id(DOCUMENTS[1], p) for p in NAMES}


def problems(text_lines, lead, product):
    text = '\n'.join(text_lines)
    found = [line for line in text_lines if not FACTS.holds(line, lead, product) or BANNED.search(line)]
    missing = FACTS.unsaid(text, lead, product)
    return [(lead, product, item) for item in found + ([f'does not say {missing}'] if missing else [])]


@pytest.mark.parametrize('variant', VARIANTS)
@pytest.mark.parametrize('here', STATES)
def test_every_line_of_every_cell_is_true(tmp_path, monkeypatch, here, variant):
    """The real service; its index holds every cell and is not parsed again for each search."""
    monkeypatch.setattr(svc, 'load_index', lambda _ws, _ports: (INDEX, []))
    service, wrong = service_of(tmp_path)[0], []
    for there in STATES:
        for lead in CELLS[here, there, variant]:
            for product in (None, CLIENT, ARM):
                if product and not FACTS.any_row(lead, {product}):
                    with pytest.raises(KbcStoreError, match='not one of the products'):
                        service.search(lead, product=SCOPES[product])
                    continue
                text = service.search(lead, product=product and SCOPES[product]).text
                wrong += [((here, there), *item) for item in problems(text.splitlines(), lead, product)]
    assert wrong == []


def test_the_sentences_stay_true_for_a_product_without_any_row():
    """A search refuses such a product; the function is total anyway, whatever a later caller passes."""
    wrong = []
    for lead in {lead for leads in CELLS.values() for lead in leads}:
        kind = 'kb' if lead.startswith('KB') else 'cve'
        look = INDEX.lookup_kb if kind == 'kb' else INDEX.lookup_cve
        full = look(lead, now=NOW)
        for product in (p for p in NAMES if not FACTS.any_row(lead, {p})):
            shown = look(lead, scope_id=SCOPES[product], now=NOW)
            lines = svc.closing_text(kind, lead, full.status, full, shown, NAMES[product])
            wrong += problems(lines, lead, product)
    assert wrong == []


# ---------------------------------------------------------------- the reported cases, in their own words

def note(products):
    known_issue = h.remediation(5, f'Known issue {h.KB_CLIENT}', products)
    return h.vulnerability(h.CVE_B, 'note', remediations=[known_issue])


def test_a_mentioned_kb_is_not_called_absent_when_another_product_has_the_disputed_row(tmp_path):
    service, (month, _negative) = service_of(
        tmp_path, cvrf([ARM], others=[note([CLIENT])]), csaf(not_affected=[ARM]))
    out = service.search(h.KB_CLIENT, product=scope_id(month))
    assert (out.exit, out.result['state']) == (4, 'PRODUCT_SELECTED') and 'Mentioned only:' in out.text
    assert out.text.splitlines()[-2:] == [
        f'In the documents checked, {h.KB_CLIENT} has no current fix row for {NAMES[CLIENT]} that could be '
        f'used. {UPDATES}.',
        'Every current fix row for other products is disputed.']


@pytest.mark.parametrize('lead', [h.KB_CLIENT, h.CVE_A])
def test_a_superseded_row_beside_a_disputed_one_is_neither_absent_nor_disputed(tmp_path, lead):
    service, (older, _newer, _negative) = service_of(
        tmp_path, cvrf([CLIENT, ARM], released='2099-02-10'), cvrf([CLIENT]), csaf(not_affected=[CLIENT]))
    out = service.search(lead, product=scope_id(older, ARM))
    assert out.exit == 4 and 'was not found' not in out.text
    assert out.text.splitlines()[-2:] == [
        f'In the documents checked, {lead} has no current fix row for {NAMES[ARM]} that could be used. '
        f'{UPDATES}.',
        'Every current fix row for other products is disputed.']
    assert f'Every current fix row for {lead}' in service.search(lead).text


def test_a_kb_search_says_nothing_about_the_products_that_another_kb_covers(tmp_path):
    shared = h.vulnerability(h.CVE_B, 'B', remediations=[h.remediation(2, h.KB_CLIENT, [CLIENT]),
                                                         h.remediation(2, 'KB5099777', [ARM])])
    service, (month,) = service_of(tmp_path, cvrf([CLIENT, ARM], others=[shared]))
    text = service.search(h.KB_CLIENT, product=scope_id(month, ARM)).text
    assert 'Microsoft lists' not in text
    assert (f'In the documents checked, {h.KB_CLIENT} has a usable current fix row for {h.CVE_B} for other '
            'products only. This search did not look for other KBs.') in text.splitlines()
    assert f'KB5099777  {h.CVE_B}  {NAMES[ARM]}' in service.search(h.CVE_B, product=scope_id(month, ARM)).text


def test_a_cve_that_a_document_lists_without_a_kb_is_not_called_absent(tmp_path):
    service, _docs = service_of(tmp_path, csaf(not_affected=[CLIENT]))
    listed, absent = service.search(h.CVE_A), service.search(h.CVE_B)
    assert listed.exit == absent.exit == 4 and listed.result['cards']
    assert 'was not found' not in listed.text and f'{h.CVE_A} has no current fix row' in listed.text
    assert f'{h.CVE_B} was not found in the documents checked.' in absent.text


@pytest.mark.parametrize('lead', ['KB5041571', 'CVE-2024-38193'])
def test_a_fix_row_that_import_withheld_is_not_called_unlisted(tmp_path, lead):
    """An unverified product status withholds the native row (B3.1); the document still contains it."""
    path = Path(__file__).parent / 'fixtures/kbcve/msrc/2024-Aug-CVE-2024-38193.facts.json'
    value = copy.deepcopy(json.loads(path.read_bytes()))
    value['Vulnerability'][0]['ProductStatuses'][0]['Type'] = 4
    raw = json.dumps(value).encode()
    service, _docs = service_of(tmp_path)
    with WorkspaceStore(service.root) as store:
        month = import_bytes(raw, now=NOW)
        assert not month.edges and 'PRODUCT_STATUS_UNRESOLVED' in {p.code for p in month.problems}
        store.add_document(month, raw)
    out = service.search(lead)
    assert out.exit == 4 and 'that could be used' in out.text.splitlines()[-1]


def test_an_incomplete_search_explains_its_rows_but_never_an_absence(tmp_path):
    service, (month, _negative) = service_of(tmp_path, cvrf([CLIENT]), csaf(not_affected=[CLIENT]))
    path = tmp_path / 'scope.json'
    path.write_text(json.dumps({'doc_ids': [month.doc_id, 'f' * 64]}), encoding='utf-8')
    held = service.search(h.KB_CLIENT, scope_file=path)
    absent = service.search('KB5099777', scope_file=path)
    assert held.exit == absent.exit == 3 and f'Every current fix row for {h.KB_CLIENT}' in held.text
    assert absent.text.count('\n') == 0 and 'was not found' not in absent.text
