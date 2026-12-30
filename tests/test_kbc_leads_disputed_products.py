"""`kb leads` lists the CVEs its sources name for other products only from the rows the index admits: a row that another
document or revision disputes is never shown as a plain vendor fix for that product. SYNTHETIC documents; offline."""
from __future__ import annotations

import kbc_helpers as h
import pytest
from kbc_conflict_support import cvrf, scope_id, service_of
from kbc_k1_support import no_sockets  # noqa: F401
from kbc_k3_support import write_pair

from patchtrace.kbcorrelation.cli_leads import default_alignment, leads_report
from patchtrace.kbcorrelation.leads import (
    EngineRow,
    EngineSignal,
    EngineView,
    NotApplicable,
    _loose_chips,
    build_leads,
    render_text,
)

pytestmark = pytest.mark.usefixtures('no_sockets')
CLIENT, SERVER, ARM = h.PRODUCT_CLIENT, h.PRODUCT_SERVER, h.PRODUCT_ARM
NAMES = {p['product_id']: p['name'] for p in h.PRODUCTS}
OTHER = 'CVE-2099-20008'


class Engine:
    """One changed function with a signal that aligns with CWE-125, the CWE stated for OTHER."""

    def read(self, _project_dir):
        alignment = default_alignment()
        signal = EngineSignal(alignment.detectors['CWE-125'][0], sorted(alignment.aligning)[0], 'group')
        return EngineView(1, 'run', 'a' * 64, 'b' * 64, (EngineRow('match', 'f', 'modified', 1, (signal,)),))


def month(*rows, **options):
    """The month the context is prepared from: the client fix of the searched KB and `rows`."""
    return cvrf([CLIENT], cwe='CWE-79', others=rows, **options)


def fixes(*products):
    return h.vulnerability(OTHER, 'Other', cwe=('CWE-125', 'Out-of-bounds Read'),
                           remediations=[h.remediation(2, 'KB5099776', list(products))])


def denies(*products):
    """Another month whose only statement is that OTHER does not affect `products`."""
    return cvrf([], cve=OTHER, not_affected=list(products), month='2099-Mar', released='2099-03-13')


def leads(tmp_path, *values, later=()):
    """The report of a client context prepared from `values`, read after the documents `later` were imported too."""
    service, docs = service_of(tmp_path, *values)
    found = service.search(h.KB_CLIENT, product=scope_id(docs[0])).result['investigation_id']
    old, new = write_pair(tmp_path)
    assert service.import_pair(found, str(old), str(new), str(tmp_path / 'P')).exit == 0
    service_of(tmp_path, *later)
    return leads_report(service, Engine(), str(tmp_path / 'P'))


def chip(report):
    lead, = report.unattributed
    return next(c.text for c in lead.chips if c.channel == 'applicability')


def test_an_undisputed_row_of_another_product_is_listed_as_before(tmp_path):
    report = leads(tmp_path, month(fixes(ARM)))
    row, = report.not_applicable
    assert (row.cve, row.products, row.text) == (OTHER, (NAMES[ARM],), f'{OTHER} ({NAMES[ARM]} only)')
    assert chip(report) == f'no applicable CVE: its aligned CWE-125 {OTHER} lists {NAMES[ARM]} only'


@pytest.mark.parametrize('when', ['before', 'later'])
def test_a_row_another_document_contradicts_is_shown_as_disputed(tmp_path, when):
    """The contradicting document counts wherever it is loaded, also when it came after the context."""
    values = (month(fixes(ARM)), denies(ARM))
    report = leads(tmp_path, *values) if when == 'before' else leads(tmp_path, values[0], later=values[1:])
    row, = report.not_applicable
    assert (row.cve, row.products, row.text) == (OTHER, (), f'{OTHER} (disputed for {NAMES[ARM]})')
    assert f'NOT APPLICABLE  {OTHER} (disputed for {NAMES[ARM]})' in render_text(report)
    assert chip(report) == 'no applicable CVE in the context aligns with this change'


def test_a_row_that_a_competing_revision_lacks_is_shown_as_disputed(tmp_path):
    """Two files of one month with the same date: nothing says which one is newer."""
    report = leads(tmp_path, month(fixes(ARM)), month())
    row, = report.not_applicable
    assert (row.cve, row.products, row.text) == (OTHER, (), f'{OTHER} (disputed for {NAMES[ARM]})')


def test_only_the_disputed_product_is_marked(tmp_path):
    report = leads(tmp_path, month(fixes(ARM, SERVER)), denies(ARM))
    row, = report.not_applicable
    assert (row.products, row.text) == ((NAMES[SERVER],),
                                        f'{OTHER} ({NAMES[SERVER]} only; disputed for {NAMES[ARM]})')
    assert chip(report).endswith(f'lists {NAMES[SERVER]} only')


def test_a_disputed_row_of_the_chosen_product_does_not_make_the_cve_inapplicable(tmp_path):
    assert leads(tmp_path, month(fixes(CLIENT, SERVER)), denies(CLIENT)).not_applicable == ()


def test_rows_of_a_replaced_source_stay_listed_in_the_stale_report(tmp_path):
    report = leads(tmp_path, month(fixes(ARM)), later=[month(released='2099-02-20')])
    assert report.stale_reasons[-1] == 'advisory-revision'
    assert [row.text for row in report.not_applicable] == [f'{OTHER} ({NAMES[ARM]} only)']


# ---------------------------------------------------------------- long product lists

MANY = tuple(f'Windows 10 Version {n} for x64-based Systems' for n in range(1601, 1641))


def line(products, disputed):
    """The row of one CVE as the report holds it, without documents: `build_leads` words it."""
    row, = build_leads(None, None, alignment=default_alignment(),
                       elsewhere=[NotApplicable(OTHER, products, None, disputed)]).not_applicable
    assert row.products == products and row.disputed == disputed  # the JSON lists all of them
    assert len(row.text) <= 500 and row.text.startswith(f'{OTHER} (') and row.text.endswith(')')
    return row.text


def test_disputed_products_are_shortened_only_when_the_line_is_full():
    held = MANY[:8]
    assert line((), held) == f'{OTHER} (disputed for {", ".join(held)})'
    assert line(('Windows Server 2025',), held[:7]) == (f'{OTHER} (Windows Server 2025 only; disputed for '
                                                         f'{", ".join(held[:7])})')


@pytest.mark.parametrize('products', [(), ('Windows Server 2025',)])
def test_a_line_that_is_exactly_full_names_every_disputed_product(products):
    words = len(line(products, ('x',))) - 1
    for spare in (0, -1):
        names = ('A' * 200, 'B' * (500 - words - 202 - spare))
        text = line(products, names)
        assert (len(text) == 500 and ', '.join(names) in text) if spare == 0 else ' and 1 more)' in text


def test_a_long_product_list_does_not_hide_the_dispute():
    text = line(MANY, ('Windows Server 2025',))
    assert text.endswith(' more only; disputed for Windows Server 2025)')
    shown = [name for name in MANY if name in text]
    assert shown == list(MANY[:len(shown)]) and f' and {len(MANY) - len(shown)} more only' in text


def test_both_long_lists_say_how_many_products_they_leave_out():
    stated, held = line(MANY, MANY).split(' only; disputed for ')
    for part, end in ((stated, ''), (held, ')')):
        shown = part.count('Version')
        assert shown >= 3 and part.endswith(f' and {len(MANY) - shown} more{end}')


def test_a_list_that_just_fits_is_complete_and_one_overlong_name_is_marked():
    for size in range(400, 520):
        text = line(('A' * (size // 2), 'B' * (size - size // 2)), ())
        assert ('B' in text and 'more' not in text) or text.endswith(' and 1 more only)')
    assert line(('C' * 900,), ('D' * 900, 'E')).count('...') == 2
    assert line((), ('Windows Server 2025',)) == f'{OTHER} (disputed for Windows Server 2025)'
    assert line((), ()) == f'{OTHER} (other products only)'


def test_the_reason_beside_a_function_ends_its_product_list_too():
    view = Engine().read('')
    report = build_leads(None, view, alignment=default_alignment())  # no context: nothing is compared
    assert 'only' not in chip(report)
    elsewhere = [NotApplicable(OTHER, MANY, 'CWE-125')]
    chips = _loose_chips(view.rows[0], elsewhere, default_alignment(), False, True)
    text = next(c.text for c in chips if c.channel == 'applicability')
    assert text.startswith(f'no applicable CVE: its aligned CWE-125 {OTHER} lists {MANY[0]}, ')
    assert text.endswith(f' and {len(MANY) - text.count("Version")} more only')
