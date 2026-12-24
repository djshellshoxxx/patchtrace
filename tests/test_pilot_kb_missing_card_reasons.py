"""The reason for a CVE without a card says only what the retained context records (program-e/pilot-retained-cvrf-context.md,
"Truth table"). Every state is made by the production importers and context builder, and each sentence is checked
against what the authored documents hold, not against the code that chose it. SYNTHETIC data; offline.
"""
from __future__ import annotations

import json

import kbc_helpers as h
import pytest
from kbc_conflict_support import NOW, bundle, csaf, cvrf, doc, index_of, scope_id
from kbc_k1_support import json_bytes
from kbc_k3_support import Kb, write_pair
from kbc_k4a_support import apply_diff
from test_pilot_kb_context import captured, gathered, import_csaf, publish, revised
from test_pilot_kb_context_cards import (  # noqa: F401
    advisory_channel,
    import_advisory,
    offline,
    ranked,
    retain,
    service,
)

from patchtrace import cli
from patchtrace.kbcorrelation.sources.scope import (
    build_coverage,
    corpus_scope,
    months_scope,
    parse_scope_file,
)
from patchtrace.pilot import read_model, report
from patchtrace.pilot.limits import PilotError
from patchtrace.pilot.sources import kb_context
from patchtrace.pilot.why import RETAINED_CONFLICT, RETAINED_COPY

A, B = h.CVE_A, h.CVE_B
CLIENT, SERVER = h.PRODUCT_CLIENT, h.PRODUCT_SERVER
FEB, MAR = '2099-Feb', '2099-Mar'
DISPUTED, NO_ROW = 'every current fix row found', 'no undisputed current fix row was found'
CHECKED, PRODUCT = 'in the documents checked', 'for the selected product'
PARTIAL, NOTHING = 'not every requested document was checked', 'no document in the requested scope was checked'
UNRECORDED = 'complete document coverage is not recorded'
OLD_LINE = '{} has no advisory text in the loaded documents; no interpretation was made.'


# --- the pure function: every cell of the table ------------------------------------------------------------

ROWS = {'disputed': f'{DISPUTED}{{product}} {CHECKED} is disputed',
        'kb-disputed': 'a vendor fix row for the selected KB is disputed',
        'unplaced': 'no advisory card could be tied to an exact place in a source document',
        'no-row': f'{NO_ROW}{{product}} {CHECKED}',
        'conflict': 'the retained documents disagree about a vendor fix row',
        'none': 'the retained context records no advisory card'}
CLAUSES = {'complete': '', 'partial': f'; {PARTIAL}', 'unrecorded': f'; {UNRECORDED}', 'nothing': f'; {UNRECORDED}'}


@pytest.mark.parametrize('product', [False, True])
@pytest.mark.parametrize('coverage', CLAUSES)
@pytest.mark.parametrize('row', ROWS)
def test_the_reason_is_the_cell_of_the_truth_table(row, coverage, product):
    said = kb_context.missing_card_reason(row, coverage=coverage, product=product)
    if coverage == 'nothing' and row in ('no-row', 'none'):
        assert said == NOTHING
    else:
        assert said == ROWS[row].format(product=f' {PRODUCT}' if product else '') + CLAUSES[coverage]
    longest = 'CVE-2099-' + '9' * 19
    assert len(kb_context.CHANNEL_REASON.format(cve=longest, reason=said)) <= 200  # the channel line is not cut
    assert len(RETAINED_COPY.format(reason=said)) <= 300


def record(requested, inspected, **more):
    return build_coverage(source_kind='cvrf-month', scope=months_scope([FEB]), requested=requested,
                          inspected=inspected, retrieved_at=NOW, **more)


@pytest.mark.parametrize('records, state', [
    ((), 'unrecorded'), ((record([FEB], [FEB]),), 'complete'),
    ((record([FEB], [FEB], stale=True),), 'complete'),  # an old cache was still checked in full
    ((record([FEB, MAR], [FEB]),), 'partial'), ((record([FEB, MAR], [FEB], failed=[(MAR, 'unreadable')]),), 'partial'),
    ((record([MAR], []),), 'nothing'), ((record([], []),), 'nothing'),
    ((record([FEB], [FEB], scope_known=False),), 'unrecorded'),
    ((record([FEB], [FEB], unfetchable=[FEB]),), 'unrecorded'),  # contradicts itself, so nothing is concluded
    ((record([FEB], [FEB]), record([MAR], [])), 'partial'),
    ((record([FEB, MAR], [FEB]), record([MAR], [MAR])), 'unrecorded')])
def test_the_coverage_is_read_from_the_recorded_search(records, state):
    assert kb_context.coverage_state(records) == state


# --- real contexts, checked against the authored documents ---------------------------------------------------

def mixed_month():
    """The client row is disputed by another document; another KB of the same CVE fixes the server undisputed."""
    value = cvrf([CLIENT])
    value['vulnerabilities'][0]['remediations'].append(
        {**h.remediation(2, h.KB_SERVER, [SERVER]), 'supersedes': []})
    return value


def own_dispute():
    """The document itself calls the product it fixes not affected."""
    return cvrf([CLIENT], not_affected=[CLIENT])


CLIENT_SCOPE = scope_id(doc(csaf(fixed=[CLIENT])))
UNRELATED = cvrf([CLIENT], cve=B)
#: name -> (documents, product scope, lead KB, does an undisputed / a disputed current row for A match the choice?)
WORLDS = {
    'disputed by another document': ((cvrf([CLIENT]), csaf(not_affected=[CLIENT])), None, None, False, True),
    'disputed for the chosen product only': ((mixed_month(), csaf(not_affected=[CLIENT])), CLIENT_SCOPE, None,
                                             False, True),
    'disputed inside its own document': ((own_dispute(),), None, None, False, True),
    'a fix for another product only': ((cvrf([SERVER]), csaf(fixed=[CLIENT], cve=B)), CLIENT_SCOPE, None,
                                       False, False),
    'the CVE is not listed': ((UNRELATED,), None, None, False, False),
    'the CVE is listed without a fix': ((cvrf([]),), None, None, False, False),
    'the KB row is disputed, another KB is not': ((mixed_month(), csaf(not_affected=[CLIENT])), None, h.KB_CLIENT,
                                                  True, True),
}
COVERAGES = ('complete', 'cached', 'partial', 'nothing', 'absent')
CELLS = [(world, coverage, build) for world in WORLDS for coverage in COVERAGES for build in ('this', 'released')
         # The released build kept no line about a disputed KB row, and a KB nobody searched has no row.
         if not (WORLDS[world][2] and (build == 'released' or coverage == 'nothing'))]


def selection(coverage, index):
    if coverage == 'cached':
        return corpus_scope(d.doc_id for d in index.documents)
    months = {'partial': [FEB, MAR], 'nothing': [MAR]}.get(coverage, [FEB])
    advisories = [d.doc_id for d in index.documents if d.source.release_id is None] if coverage != 'nothing' else []
    return parse_scope_file('\n'.join([*months, *advisories]))


def as_released(made):
    """What the released build (origin/main, 0.1.0-beta) kept for the same search: it wrote one line for a CVE
    without an undisputed row, whether a disputed one exists or not, and named no conflict and no KB row."""
    kept = [u for u in made.context.unknowns
            if not u.startswith(('SOURCE_STATUS_CONFLICT:', 'CARD_SOURCE_CONFLICT:', A))]
    return made.context.model_copy(update={'unknowns': (*kept, OLD_LINE.format(A))})


def check(said, *, undisputed, disputed, product, coverage, requested, inspected):
    """Every claim of the sentence, one by one, against what the authored documents and the search hold."""
    if DISPUTED in said:
        assert disputed and not undisputed
    if NO_ROW in said:
        assert not undisputed
    if 'is disputed' in said or 'disagree' in said:
        assert disputed
    assert (PRODUCT in said) <= product
    if DISPUTED in said or NO_ROW in said:
        assert CHECKED in said and (PRODUCT in said) == product
    # What was not checked is said, and only then.
    assert (PARTIAL in said) == (coverage == 'partial') == bool(coverage != 'absent' and inspected
                                                                and set(requested) - set(inspected))
    assert (NOTHING in said) == (coverage == 'nothing')
    assert (UNRECORDED in said) == (coverage == 'absent')
    if coverage == 'nothing':
        assert not inspected and said == NOTHING
    # Never about documents that were chosen but not checked, about every document, or about the text of the CVE.
    assert not any(x in said for x in ('selected documents', 'there is no', 'advisory text', 'loaded documents'))


@pytest.mark.parametrize('world, coverage, build', CELLS)
def test_every_state_gives_a_true_reason_everywhere_it_is_shown(service, world, coverage, build):  # noqa: F811
    documents, product, kb, undisputed, disputed = WORLDS[world]
    index = index_of(*map(doc, documents))
    made = bundle(index, scope=selection(coverage, index), scope_id=product, **(
        {'lead': kb, 'cves': ()} if kb else {}))
    searched, = made.context.coverage
    context = as_released(made) if build == 'released' else made.context
    if coverage == 'absent':  # a record from before a context kept its one search
        context = context.model_copy(update={'coverage': ()})
    sides = {a.side: a.sha256 for a in service.project.artifacts}
    publish(service, revised(made, context=context, older_sha=sides['older'], newer_sha=sides['newer']))
    (cve, said), = captured(service).left_out
    assert cve == A
    facts = dict(undisputed=undisputed, disputed=disputed, product=product is not None, coverage=coverage,
                 requested=searched.requested_ids, inspected=searched.inspected_ids)
    if coverage == 'nothing':
        facts.update(undisputed=False, disputed=False)
    check(said, **facts)
    if build == 'this' and disputed and coverage != 'nothing':
        assert 'disputed' in said and 'undisputed' not in said  # the more telling fact, where it is recorded
    assessment = ranked(service)
    line, = (x for x in assessment.limitations if A in x)
    assert said in line and 'unknown, not a negative result' in line
    assert said in advisory_channel(assessment).reason
    assert said in ' '.join(read_model.contexts_of(assessment)[0].banners)


@pytest.mark.parametrize('contexts', [1, 2])
@pytest.mark.parametrize('count', [1, 2, 3, 4, 1234])
def test_every_limitation_line_keeps_its_caution_within_the_line_limit(contexts, count):
    """An assessment cuts a line at 300 characters; the caution at its end is the part that must not go."""
    cves = [f'CVE-2099-{n:07d}' for n in range(5000000, 5000000 + count)]
    source = kb_context.ProjectAdvisorySource.__new__(kb_context.ProjectAdvisorySource)
    source.snapshot = kb_context.ContextSnapshot(bundles=(None,) * contexts)
    source._cves = ()
    for row in ROWS:
        for coverage in CLAUSES:
            reason = kb_context.missing_card_reason(row, coverage=coverage, product=True)
            source._without_card = tuple((cve, reason) for cve in cves)
            said, = source.limitations()
            assert len(said) <= 300 and cves[0] in said and f'): {reason}. ' in said
            assert said.endswith(f'No lead for {"it" if count == 1 else "them"}; that is unknown, not a negative '
                                 'result.')  # other CVEs can have leads in the same assessment
            named = sum(cve in said for cve in cves[:3])
            assert named == count or f' and {count - named} more' in said


def test_a_document_that_was_not_loaded_can_hold_the_undisputed_fix(service):  # noqa: F811
    """The March document exists and fixes the CVE. The context could not know, so the words must leave room."""
    february = tuple(map(doc, (cvrf([CLIENT]), csaf(not_affected=[CLIENT]))))
    march = doc(cvrf([SERVER], month=MAR, kb=h.KB_SERVER))
    assert index_of(*february, march).lookup_cve(A, now=NOW).edges
    index = index_of(*february)
    made = bundle(index, scope=selection('partial', index))
    sides = {a.side: a.sha256 for a in service.project.artifacts}
    publish(service, revised(made, older_sha=sides['older'], newer_sha=sides['newer']))
    (_cve, said), = captured(service).left_out
    assert said == f'{DISPUTED} {CHECKED} is disputed; {PARTIAL}'


def test_two_contexts_with_different_reasons_are_both_stated(service):  # noqa: F811
    """Each sentence is about one context, so neither the dispute nor the unchecked document may hide the other."""
    retain(service, cvrf([CLIENT]), csaf(not_affected=[CLIENT]))
    index = index_of(doc(UNRELATED))
    made = bundle(index, scope=months_scope([FEB, MAR]))
    sides = {a.side: a.sha256 for a in service.project.artifacts}
    publish(service, revised(made, older_sha=sides['older'], newer_sha=sides['newer'],
                             investigation_id='00000000-0000-4000-8000-000000000032'))
    reasons = [said for cve, said in captured(service).left_out if cve == A]
    assert reasons == [f'{DISPUTED} {CHECKED} is disputed', f'{NO_ROW} {CHECKED}; {PARTIAL}']
    assessment = ranked(service)
    for said in reasons:
        assert any(said in x and A in x for x in assessment.limitations)
    assert 'the limitations give the reasons' in advisory_channel(assessment).reason
    with pytest.raises(PilotError) as error:
        gathered(service, named=(A,))
    assert reasons[0] in error.value.message and 'also give the reason of another context' in error.value.message
    import_csaf(service)
    context = next(c for c in gathered(service).contexts if c.cve == A)
    assert all(RETAINED_COPY.format(reason=said) in context.limitations for said in reasons)


@pytest.mark.parametrize('line, row', [
    # The words after the CVE belong to the KB feature. A new wording must not turn into another claim.
    (f'{A}: every fix row that the documents checked hold is disputed; no interpretation was made.', DISPUTED),
    (f'{A}: no current fix row was found in the documents checked; no interpretation was made.', NO_ROW),
    (f'{A} has no undisputed fix row in the documents checked.', NO_ROW),
    (OLD_LINE.format(A), NO_ROW),
    (f'{A}: something a later build says, with a disputed word in it.', 'records no advisory card'),
    (f'{A} is left out of the context: its KB5099001 row is disputed.', 'row for the selected KB is disputed')])
def test_a_reworded_line_is_read_by_its_structure_or_claims_nothing(service, line, row):  # noqa: F811
    made = retain(service, UNRELATED)
    publish(service, revised(made, context=made.context.model_copy(update={'unknowns': (line,)})))
    (_cve, said), = captured(service).left_out
    assert row in said


# --- a recorded status conflict is always disclosed ------------------------------------------------------------

def carded_conflict(service, **kwargs):  # noqa: F811
    """The client row is disputed and the server row is not: the CVE has a card, and a conflict beside it."""
    made = retain(service, mixed_month(), csaf(not_affected=[CLIENT]), **kwargs)
    assert [c.cve for c in made.context.cards] == [A]
    assert any(u.startswith(f'SOURCE_STATUS_CONFLICT: {A} ') for u in made.context.unknowns)
    return made


@pytest.mark.parametrize('gate', ['none', 'applies', 'not-applicable'])
def test_a_conflict_beside_a_card_is_disclosed_with_and_without_a_stored_gate(service, gate):  # noqa: F811
    carded_conflict(service)
    if gate != 'none':
        import_csaf(service, gate=gate)
    context = next(c for c in ranked(service).cves if c.cve == A)
    assert context.gate == ('unverified' if gate == 'none' else gate)
    assert RETAINED_CONFLICT in context.limitations


def test_a_conflict_beside_a_card_stands_above_the_leads_whose_gate_applies(service, capsys):  # noqa: F811
    carded_conflict(service)
    import_csaf(service)
    assessment = ranked(service)
    assert next(c.banners for c in read_model.contexts_of(assessment) if c.cve == A) == (RETAINED_CONFLICT,)
    assert f'\n> {RETAINED_CONFLICT}\n' in report.to_markdown(assessment)
    root = service.root
    service.close()
    assert cli.main(['pilot', 'leads', str(root)]) == 0
    assert f'\n  {RETAINED_CONFLICT}\n' in capsys.readouterr().out


@pytest.mark.parametrize('line', [
    f'CARD_FACT_SOURCE_MISSING: {A} has no JSON-located advisory card; the CVE was left out of the context '
    '(cvrf: cve)', OLD_LINE.format(A)])
@pytest.mark.parametrize('stored', [False, True])
def test_a_conflict_behind_another_reason_is_disclosed_as_well(service, line, stored):  # noqa: F811
    made = retain(service, cvrf([CLIENT]), csaf(not_affected=[CLIENT]))
    conflict, = (u for u in made.context.unknowns if u.startswith('SOURCE_STATUS_CONFLICT:'))
    publish(service, revised(made, context=made.context.model_copy(update={'unknowns': (conflict, line)})))
    if stored:
        import_csaf(service)
        assessment = ranked(service)
        context = next(c for c in assessment.cves if c.cve == A)
        assert context.gate == 'applies' and RETAINED_CONFLICT in context.limitations
        assert RETAINED_CONFLICT in next(c.banners for c in read_model.contexts_of(assessment) if c.cve == A)
        return
    assert any('disagree about a vendor fix row' in x and A in x for x in ranked(service).limitations)
    with pytest.raises(PilotError) as error:
        gathered(service, named=(A,))
    assert error.value.message.endswith('retained KB documents disagree about a vendor fix row of it')


def test_a_dispute_in_one_context_does_not_stand_for_the_conflict_of_another(service):  # noqa: F811
    carded_conflict(service)
    retain(service, cvrf([CLIENT], month=MAR), csaf(not_affected=[CLIENT], tracking='PT-SYNTH-OTHER'))
    context, = (c for c in gathered(service).contexts if c.cve == A)
    assert RETAINED_COPY.format(reason=f'{DISPUTED} {CHECKED} is disputed') in context.limitations
    assert RETAINED_CONFLICT in context.limitations


def test_a_withdrawn_card_does_not_take_the_conflict_with_it(service):  # noqa: F811
    """Another context withdrew the card, so the CVE has neither a context nor a reason. Its conflict stays."""
    carded_conflict(service)
    made = retain(service, cvrf([CLIENT], month=MAR))
    publish(service, revised(made, context=made.context.model_copy(update={'cards': ()}), card_facts=(),
                             cwe_profiles=(), hypotheses=()))
    assessment = ranked(service)
    assert assessment.cves == ()
    assert any('disagree about a vendor fix row' in x and A in x for x in assessment.limitations)


def test_no_conflict_is_claimed_where_none_is_recorded(service):  # noqa: F811
    retain(service, cvrf([CLIENT]))
    import_csaf(service)
    assessment = ranked(service)
    said = [*assessment.limitations, *(x for c in assessment.cves for x in c.limitations)]
    assert not any('disagree about a vendor fix row' in x for x in said)


# --- the real command line --------------------------------------------------------------------------------------

@pytest.mark.parametrize('months, expected', [
    (MAR, NOTHING), (f'{FEB},{MAR}', f'{NO_ROW} {CHECKED}; {PARTIAL}'), (FEB, f'{NO_ROW} {CHECKED}')])
def test_the_command_line_from_the_search_to_the_leads_states_what_was_checked(tmp_path, capsys, months, expected):
    kb = Kb(tmp_path, capsys)
    source = tmp_path / 'february.json'
    source.write_bytes(json_bytes(UNRELATED))
    assert kb('index', 'import', str(source))[0] == 0
    _code, found = kb.search(A, '--months', months)
    older, newer = write_pair(tmp_path)
    project = tmp_path / 'P'
    assert kb('import-pair', found['result']['investigation_id'], '--older', str(older), '--newer', str(newer),
              '--project', str(project))[0] == 0
    apply_diff(project, tmp_path)
    assert cli.main(['pilot', 'leads', str(project), '--json']) == 0
    line, = (x for x in json.loads(capsys.readouterr().out)['result']['limitations'] if A in x)
    assert f'{expected}. No lead' in line
    assert cli.main(['pilot', 'leads', str(project), '--cve', A, '--json']) == 4
    refused, = json.loads(capsys.readouterr().out)['result']['limitations']
    assert refused.endswith(expected)
