"""A withheld CWE or title is never rendered as "not stated by the vendor" (SPEC-31-E E7, SPEC-50 A-5).
SYNTHETIC data; offline."""
from __future__ import annotations

import ssl  # noqa: F401  # loaded before no_sockets replaces socket.socket

import kbc_helpers as h
import pytest
from kbc_conflict_support import bundle, csaf, cvrf, doc, index_of, service_of
from kbc_k1_support import no_sockets  # noqa: F401
from kbc_k3_support import write_pair

from patchtrace.kbcorrelation import export
from patchtrace.kbcorrelation.context import LIMITATION
from patchtrace.report2 import kb_context
from patchtrace.report2.text import CAP_ADVISORY

pytestmark = pytest.mark.usefixtures('no_sockets')
CLIENT = h.PRODUCT_CLIENT
FALSE_CLAIM = 'not stated by the vendor'


def rendered(value):
    """(the CWE and title lines of the Markdown export, the lines of each report2 `cve` record)."""
    text = export.to_markdown(value, lambda s: s)
    records, _notes = kb_context.records(value)
    return text, {r.id: r.text.split('\n') for r in records if r.kind == 'cve'}


def line(lines, label):
    found, = [x for x in lines if x.startswith(label)]
    return found


def test_a_cwe_withheld_between_source_kinds_is_called_withheld_with_both_sources_named():
    a, b = doc(cvrf([CLIENT], cwe='CWE-79')), doc(csaf(fixed=[CLIENT], cwe='CWE-89'))
    text, records = rendered(bundle(index_of(a, b)))
    record = records[h.CVE_A]
    assert FALSE_CLAIM not in text + '\n'.join(record)
    assert line(text.split('\n'), '- CWE: ') == '- CWE: withheld, because the sources disagree (see Unknowns)'
    assert line(record, 'CWE: ') == 'CWE: withheld, because the sources disagree'
    conflict = line(record, 'Conflict: CARD_SOURCE_CONFLICT: ')
    assert all(x in conflict for x in ('CWE-79', 'CWE-89', a.doc_id, b.doc_id))


def test_a_title_or_cwe_withheld_inside_one_source_kind_is_called_withheld():
    """Two files of one month with equal dates both stay active, so their different facts have no winner."""
    a, b = doc(cvrf([CLIENT], cwe='CWE-79', title='One')), doc(cvrf([CLIENT], cwe='CWE-125', title='Two'))
    text, records = rendered(bundle(index_of(a, b)))
    for label in ('Title: ', 'CWE: '):
        assert line(text.split('\n'), f'- {label}') == f'- {label}withheld, because the sources disagree (see Unknowns)'
        assert line(records[h.CVE_A], label) == f'{label}withheld, because the sources disagree'
    assert line(records[h.CVE_A], 'Conflict: ').startswith(f'Conflict: CARD_FACT_CONFLICT: {h.CVE_A} cvrf ')


def test_a_field_without_a_source_location_is_called_withheld_for_that_reason():
    value = bundle(index_of(doc(cvrf([CLIENT], cwe=None))))
    unknowns = (*value.context.unknowns, f'CARD_FACT_SOURCE_MISSING: {h.CVE_A} stated_cwe has no complete JSON field '
                'provenance; unavailable fields were withheld')
    text, records = rendered(value.model_copy(update={
        'context': value.context.model_copy(update={'unknowns': unknowns})}))
    said = 'withheld, because its place in the source could not be located'
    assert line(records[h.CVE_A], 'CWE: ') == f'CWE: {said}' and f'- CWE: {said}' in text
    assert line(records[h.CVE_A], 'Title: ') == 'Title: CVRF title'


def test_an_unstated_cwe_is_said_of_the_source_shown_and_a_stated_one_is_unchanged():
    text, records = rendered(bundle(index_of(doc(cvrf([CLIENT], cwe=None)), doc(csaf(fixed=[CLIENT], cwe='CWE-89')))))
    assert line(records[h.CVE_A], 'CWE: ') == 'CWE: not stated in the CVRF source of this card'
    assert '- CWE: not stated in the CVRF source of this card' in text and FALSE_CLAIM not in text
    text, records = rendered(bundle(index_of(doc(cvrf([CLIENT], cwe='CWE-79')))))
    assert line(records[h.CVE_A], 'CWE: ') == 'CWE: CWE-79 (stated by vendor, CVRF)'
    assert '- CWE: CWE-79 (stated by vendor, CVRF)' in text
    assert not any(x.startswith('Conflict: ') for x in records[h.CVE_A])


def test_every_record_carries_its_own_conflict_when_the_report_cuts_the_unknowns():
    cves = [f'CVE-2099-3000{n}' for n in range(6)]
    others = [h.vulnerability(cve, 'T', cwe=('CWE-79', 'x'), remediations=[h.remediation(2, h.KB_CLIENT, [CLIENT])])
              for cve in cves[1:]]
    docs = [doc(cvrf([CLIENT], cve=cves[0], cwe='CWE-79', others=others))]
    docs += [doc(csaf(fixed=[CLIENT], cve=cve, cwe='CWE-89', tracking=f'PT-SYNTH-{cve}')) for cve in cves]
    value = bundle(index_of(*docs), lead=h.KB_CLIENT, cves=cves)
    records, notes = kb_context.records(value)
    assert any('more stored unknown(s) are not listed here' in n for n in notes)
    for record in (r for r in records if r.kind == 'cve'):
        conflict = line(record.text.split('\n'), 'Conflict: ')
        assert f'CARD_SOURCE_CONFLICT: {record.id} ' in conflict and not any(
            cve in conflict for cve in cves if cve != record.id)


def test_a_record_with_a_disputed_row_for_another_product_names_that_conflict():
    fix, negative = doc(cvrf([CLIENT, h.PRODUCT_ARM])), doc(csaf(not_affected=[h.PRODUCT_ARM]))
    _text, records = rendered(bundle(index_of(fix, negative)))
    conflict = line(records[h.CVE_A], 'Conflict: SOURCE_STATUS_CONFLICT: ')
    assert fix.doc_id in conflict and negative.doc_id in conflict


@pytest.mark.parametrize('count', [1, 9])
@pytest.mark.parametrize('size', [80, 330, 360, 500])
def test_many_conflict_lines_are_bounded_counted_and_never_cut_the_limitation(count, size):
    value = bundle(index_of(doc(cvrf([CLIENT]))))
    wide = '\u202e' * 1000  # every character grows to 8 when it is neutralized
    card = value.context.cards[0].model_copy(update={'title': wide, 'applicability': wide})
    source = value.sources[0].model_copy(update={'kind': wide, 'release_id': wide})
    lines = tuple(f'CARD_FACT_CONFLICT: {h.CVE_A} cvrf {n} '.ljust(size, 'x') for n in range(count))
    crowded = value.model_copy(update={'sources': (source,) * 9, 'card_facts': (), 'context': value.context.model_copy(
        update={'cards': (card,), 'unknowns': (*lines, f'CARD_FACT_CONFLICT: {h.CVE_A}9 cvrf other CVE')})})
    records, _notes = kb_context.records(crowded)
    record = records[-1].text
    assert len(record) <= CAP_ADVISORY and record.endswith(f'\nLimitation: {LIMITATION}')
    shown = [x for x in record.split('\n') if x.startswith('Conflict: ')]
    whole = [f'Conflict: {x}' for x in lines]
    listed = [x for x in shown if x in whole]
    assert listed == whole[:len(listed)] and listed and 'other CVE' not in record
    assert shown[len(listed):] == ([] if len(listed) == count else [
        f'Conflict: {count - len(listed)} more stored conflict line(s) for this CVE are not listed here'])


def test_the_real_export_of_a_saved_project_calls_the_cwe_withheld(tmp_path):
    service, _docs = service_of(tmp_path, cvrf([CLIENT], cwe='CWE-79'), csaf(fixed=[CLIENT], cwe='CWE-89'))
    investigation = service.search(h.KB_CLIENT).result['investigation_id']
    older, newer = write_pair(tmp_path)
    assert service.import_pair(investigation, str(older), str(newer), str(tmp_path / 'P')).exit == 0
    target = tmp_path / 'context.md'
    assert service.export(str(tmp_path / 'P'), str(target), overwrite=False).exit == 0
    text = target.read_text(encoding='utf-8').replace('\\', '')  # the real export escapes Markdown punctuation
    assert FALSE_CLAIM not in text and '- CWE: withheld, because the sources disagree (see Unknowns)' in text
    explained = service.explain(str(tmp_path / 'P'), None)
    assert 'CWE: withheld, because the sources disagree' in explained.text
    assert [row['cwe_withheld'] for row in explained.result['cves']] == ['withheld, because the sources disagree']
