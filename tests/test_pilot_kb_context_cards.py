"""Which advisory cards of a retained KB context the Leads use, and what is said about a CVE without one.

The documents are SYNTHETIC and read by the production importers; no analyzer, target or network is used.
"""
from __future__ import annotations

import hashlib
import json
import socket
import threading
import uuid

import kbc_helpers as h
import pytest
from kbc_conflict_support import NOW, bundle, csaf, cvrf, doc, index_of, scope_id
from kbc_k1_support import json_bytes
from pilot_freshness_support import loaded, put_current
from test_pilot_kb_context import captured, gathered, import_csaf, publish, revised

from patchtrace import cli
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.intelligence.storage import AdvisoryStore
from patchtrace.kev import store as kev_store
from patchtrace.pilot import keys, read_model, report
from patchtrace.pilot.limits import PilotError
from patchtrace.pilot.service import localize
from patchtrace.service import ProjectService

A, B = h.CVE_A, h.CVE_B
CLIENT, SERVER = h.PRODUCT_CLIENT, h.PRODUCT_SERVER
DISPUTED = 'every current fix row found in the documents checked is disputed'
DISPUTED_HERE = 'every current fix row found for the selected product in the documents checked is disputed'
KB_DISPUTED = 'a vendor fix row for the selected KB is disputed'
ROW_CONFLICT = 'the retained documents disagree about a vendor fix row'
NO_ROW = 'no undisputed current fix row was found in the documents checked'
NO_ROW_HERE = 'no undisputed current fix row was found for the selected product in the documents checked'


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    def denied(*_args, **_kwargs):
        raise AssertionError('a stored result needs no network')
    monkeypatch.setattr(kev_store, 'default_kev_dir', lambda: tmp_path / 'kev')
    for name in ('socket', 'create_connection', 'getaddrinfo'):
        monkeypatch.setattr(socket, name, denied)


@pytest.fixture
def service(tmp_path):
    with ProjectService.sample(tmp_path / 'case') as opened:
        yield opened


def retain(service, *values, investigation=None, **choice):
    """Attach the context the KB feature makes of these documents to the project, as an own investigation."""
    sides = {a.side: a.sha256 for a in service.project.artifacts}
    made = revised(bundle(index_of(*map(doc, values)), **choice), older_sha=sides['older'],
                   newer_sha=sides['newer'], investigation_id=investigation or str(uuid.uuid4()))
    publish(service, made)
    return made


def ranked(service, **kwargs):
    return localize(gathered(service, **kwargs), keys.default_config(), threading.Event())


def advisory_channel(assessment):
    return next(c for c in assessment.channels if c.channel == 'advisory')


def csaf_choice(service):
    """The CVRF source states the fix for another product, so the KB feature shows the CSAF card."""
    chosen = csaf(fixed=[CLIENT], cwe='CWE-89')
    fix = cvrf([SERVER], cwe='CWE-79')
    made = retain(service, fix, chosen, scope_id=scope_id(doc(csaf(fixed=[CLIENT]))))
    card, = made.context.cards
    assert (card.source_kind, card.stated_cwe) == ('csaf', 'CWE-89')
    return hashlib.sha256(json_bytes(chosen)).hexdigest()


def disputed(service, **kwargs):
    made = retain(service, cvrf([CLIENT]), csaf(not_affected=[CLIENT]), **kwargs)
    assert not made.context.cards
    return made


def import_advisory(service, value):
    target = AdvisoryStore(service.root, EnrichmentStore(service.store), service.project.id,
                           service.project.revision)
    target.add(json_bytes(value), origin='local-import', uri=None, file_name='authored.json',
               retrieved_at='2099-02-15T00:00:00Z')


# --- a CSAF card is retained context as well ---------------------------------------------------------------

def test_a_retained_csaf_card_gives_context_with_its_own_source_and_no_applicability(service):
    source = csaf_choice(service)
    inputs = gathered(service, named=(A,))
    context, = inputs.contexts
    assert (context.cve, context.gate) == (A, 'unverified')
    assert context.applicability.older == context.applicability.newer == 'unknown'
    assert context.cwe.ids == ('CWE-89',)
    assert inputs.advisory.facts_ids() == (source,) and inputs.advisory.status().state == 'available'
    stated = next(o for o in inputs.advisory_observations[A] if o.verification == 'advisory-claim')
    assert (stated.ref.kind, stated.ref.pointer, stated.ref.sha256) == (
        'csaf-card-fact', '/vulnerabilities/0/cwe/id', source)
    assert 'retained CSAF card' in stated.detail and stated.origins == ('D_vendor_text',)
    assert inputs.advisory.report(A).hypotheses.hypotheses[0].basis == 'explicit-csaf-cwe'
    assert not inputs.advisory.report(A).anchors.anchors
    assert not any('CVRF' in line for line in context.limitations if line.startswith('Retained'))


def test_an_assumption_about_a_retained_csaf_card_stays_an_assumption(service):
    csaf_choice(service)
    context, = gathered(service, named=(A,), assume=(A,)).contexts
    assert context.gate == 'asserted'
    assert any('assumed that this CVE applies' in line for line in context.limitations)


@pytest.mark.parametrize('route', ['cli', 'desktop'])
def test_leads_on_a_retained_csaf_card_are_current_until_the_card_changes(service, route):
    csaf_choice(service)
    assessment = put_current(service)
    assert [c.cve for c in assessment.cves] == [A]
    assert loaded(service, route).state == 'current'
    retain(service, csaf(fixed=[CLIENT], cwe='CWE-79'))
    after = loaded(service, route)
    assert after.state == 'stale' and 'kb_link_digest' in after.changed


def test_a_cvrf_card_stays_first_and_a_csaf_card_of_another_context_adds_no_vote(service):
    fix = cvrf([CLIENT], cwe='CWE-79')
    retain(service, fix)
    alone = gathered(service)
    retain(service, csaf(fixed=[CLIENT], cwe='CWE-89'))
    both = gathered(service)
    assert both.advisory.facts_ids() == alone.advisory.facts_ids() == (
        hashlib.sha256(json_bytes(fix)).hexdigest(),)
    assert both.advisory_observations == alone.advisory_observations
    note = 'A retained CSAF card states another CWE for this CVE; the CVRF card is used.'
    assert note in both.contexts[0].limitations and note not in alone.contexts[0].limitations


def test_disagreeing_csaf_cards_withhold_only_their_own_cve(service):
    retain(service, csaf(fixed=[CLIENT], cwe='CWE-79'))
    retain(service, csaf(fixed=[CLIENT], cwe='CWE-89'))
    retain(service, cvrf([CLIENT], cve=B), lead=B, cves=(B,))
    inputs = gathered(service)
    assert [c.cve for c in inputs.contexts] == [B]
    status = inputs.advisory.status()
    assert status.state == 'partial' and A in status.reason and 'disagree' in status.reason


# --- a CVE without a usable card is named with its reason ---------------------------------------------------

def test_a_disputed_fix_gives_no_context_and_its_reason_everywhere(service):
    disputed(service)
    assessment = ranked(service)
    assert assessment.cves == () and assessment.inputs.advisory_facts_ids == ()
    channel = advisory_channel(assessment)
    assert channel.state == 'not-run' and A in channel.reason and DISPUTED in channel.reason
    line, = (x for x in assessment.limitations if A in x)
    assert DISPUTED in line and 'unknown' in line
    assert assessment.status == 'complete'  # nothing else is missing: the code evidence was read
    banners = ' '.join(read_model.contexts_of(assessment)[0].banners)
    assert A in banners and DISPUTED in banners


@pytest.mark.parametrize('assume', [(), (A,)])
def test_a_named_disputed_cve_is_refused_with_the_reason_and_never_assumed(service, assume):
    disputed(service)
    with pytest.raises(PilotError) as error:
        gathered(service, named=(A,), assume=assume)
    assert (error.value.code, error.value.reason) == ('PT-PILOT-NOTFOUND', 'kb-context-no-card')
    assert A in error.value.message and DISPUTED in error.value.message
    with pytest.raises(PilotError) as error:
        gathered(service, assume=(A,))
    assert error.value.code == 'PT-PILOT-INPUT'


def test_the_command_line_states_the_reason(service, capsys):
    disputed(service)
    root = service.root
    service.close()
    assert cli.main(['pilot', 'leads', str(root), '--dry-run']) == 0
    out = ' '.join(capsys.readouterr().out.split())
    assert A in out and DISPUTED in out
    assert cli.main(['pilot', 'leads', str(root), '--cve', A, '--json']) == 4
    result = json.loads(capsys.readouterr().out)['result']
    assert DISPUTED in result['limitations'][0] and 'no stored advisory' not in result['limitations'][0]


def test_a_missing_cve_beside_a_usable_one_is_named(service):
    disputed(service)
    retain(service, cvrf([CLIENT], cve=B, month='2099-Mar'), lead=B, cves=(B,))
    assessment = ranked(service)
    assert [c.cve for c in assessment.cves] == [B]
    assert advisory_channel(assessment).state == 'partial' and A in advisory_channel(assessment).reason
    assert any(A in x and DISPUTED in x for x in assessment.limitations)
    assert assessment.status == 'complete'


def test_a_disputed_row_of_a_kb_lead_is_named_but_a_mere_mention_is_not(service):
    made = retain(service, cvrf([CLIENT]), csaf(not_affected=[CLIENT]), lead=h.KB_CLIENT, cves=())
    assert any('row is disputed' in line for line in made.context.unknowns)
    mention = f'{B} is mentioned in advisory text only and is left out of the context.'
    publish(service, revised(made, context=made.context.model_copy(update={
        'unknowns': (*made.context.unknowns, mention)})))
    assert captured(service).left_out == ((A, KB_DISPUTED),)


@pytest.mark.parametrize('case', ['another KB', 'another product of the KB', 'another product'])
def test_a_disputed_row_claims_nothing_about_a_fix_the_context_did_not_select(service, case, capsys):
    """The vendor fix of the server is undisputed. The context covers the client row alone, and so must the words."""
    fix = cvrf([CLIENT])
    if case == 'another product of the KB':
        fix = cvrf([CLIENT, SERVER])
    else:
        fix['vulnerabilities'][0]['remediations'].append(
            {**h.remediation(2, h.KB_SERVER, [SERVER]), 'supersedes': []})
    documents = fix, csaf(not_affected=[CLIENT])
    found = index_of(*map(doc, documents)).lookup_cve(A, now=NOW)
    assert len(found.edges) == len(found.disputed) == 1 and found.edges[0].relation == 'vendor-remediation'
    if case == 'another product':
        retain(service, *documents, scope_id=scope_id(doc(csaf(fixed=[CLIENT]))))
        reason = DISPUTED_HERE
    else:
        retain(service, *documents, lead=h.KB_CLIENT, cves=())
        reason = KB_DISPUTED
    assert captured(service).left_out == ((A, reason),)
    assessment = ranked(service)
    line, = (x for x in assessment.limitations if A in x)
    root = service.root
    service.close()
    assert cli.main(['pilot', 'leads', str(root), '--cve', A, '--json']) == 4
    refused, = json.loads(capsys.readouterr().out)['result']['limitations']
    for said in (line, refused, advisory_channel(assessment).reason,
                 ' '.join(read_model.contexts_of(assessment)[0].banners)):
        assert reason in said and 'every vendor fix row it has' not in said


def test_a_cve_without_a_fix_for_the_selected_product_is_not_said_to_be_missing_from_the_documents(service):
    documents = cvrf([SERVER]), csaf(fixed=[CLIENT], cve=B)
    assert index_of(*map(doc, documents)).lookup_cve(A, now=NOW).edges  # the server has a fix, with its text
    retain(service, *documents, scope_id=scope_id(doc(csaf(fixed=[CLIENT]))))
    assert captured(service).left_out == ((A, NO_ROW_HERE),)
    line, = ranked(service).limitations
    assert NO_ROW_HERE in line and 'no advisory text' not in line


def test_a_bare_conflict_line_says_only_that_documents_disagree(service):
    made = disputed(service)
    conflict, = (u for u in made.context.unknowns if u.startswith('SOURCE_STATUS_CONFLICT:'))
    publish(service, revised(made, lead=made.lead.model_copy(update={'kind': 'kb', 'value': h.KB_CLIENT}),
                             context=made.context.model_copy(update={'unknowns': (conflict,)})))
    assert captured(service).left_out == ((A, ROW_CONFLICT),)


@pytest.mark.parametrize('line, reason', [
    (f'CARD_FACT_SOURCE_MISSING: {A} has no JSON-located advisory card; the CVE was left out of the context '
     '(cvrf: cve)', 'no advisory card could be tied to an exact place in a source document'),
    (f'{A} has no advisory text in the loaded documents; no interpretation was made.',
     NO_ROW)])
def test_the_stated_cause_goes_before_a_conflict_about_one_row(service, line, reason):
    """A CVE can have a disputed row and an undisputed one: then the dispute is not why it has no card."""
    made = disputed(service)
    conflict, = (u for u in made.context.unknowns if u.startswith('SOURCE_STATUS_CONFLICT:'))
    publish(service, revised(made, context=made.context.model_copy(update={'unknowns': (conflict, line)})))
    assert captured(service).left_out == ((A, reason),)


def test_an_earlier_card_that_is_now_disputed_reads_as_disputed(service):
    made = retain(service, cvrf([CLIENT]))
    assert captured(service).cves == (A,)
    now = disputed(service, investigation=made.investigation_id)
    publish(service, revised(now))
    with pytest.raises(PilotError) as error:
        gathered(service, named=(A,))
    assert error.value.reason == 'kb-context-no-card' and DISPUTED in error.value.message
    status = gathered(service).advisory.status()
    assert status.state == 'failed'  # as for every withdrawn card: something that was usable is gone
    assert A in status.reason and DISPUTED in status.reason


def test_a_dispute_in_one_context_is_disclosed_beside_the_card_of_another(service):
    disputed(service)
    retain(service, cvrf([CLIENT]))
    inputs = gathered(service, named=(A,))
    context, = inputs.contexts
    assert context.gate == 'unverified'
    assert any(DISPUTED in line for line in context.limitations)
    assert inputs.advisory.status().state == 'available'


def test_a_stored_csaf_advisory_covers_the_cve_and_the_dispute_is_disclosed(service):
    disputed(service)
    import_advisory(service, csaf(not_affected=[CLIENT]))
    assessment = ranked(service)
    context, = assessment.cves
    assert context.gate != 'applies' and any(DISPUTED in line for line in context.limitations)
    assert advisory_channel(assessment).state == 'available'
    assert not any(A in x for x in assessment.limitations)


def test_a_stored_csaf_gate_keeps_precedence_over_a_dispute_in_the_retained_context(service):
    """The stored advisory is tied to these two files; the retained context never was. Only disclosed."""
    disputed(service)
    import_csaf(service)
    context = next(c for c in gathered(service, named=(A,)).contexts if c.cve == A)
    assert context.gate == 'applies' and any(DISPUTED in line for line in context.limitations)


@pytest.mark.parametrize('retained', ['disputed', 'undisputed', 'no row'])
def test_the_ranked_lists_show_a_dispute_beside_a_gate_that_applies(service, retained, capsys):
    """Leads that fit an advisory carry no other caution, so the reader of the list alone must see the dispute."""
    if retained == 'disputed':
        disputed(service)
    elif retained == 'undisputed':
        retain(service, cvrf([CLIENT]))
    else:
        retain(service, cvrf([SERVER]), csaf(fixed=[CLIENT], cve=B), scope_id=scope_id(doc(csaf(fixed=[CLIENT]))))
        assert captured(service).left_out == ((A, NO_ROW_HERE),)
    import_csaf(service)
    assessment = ranked(service)
    assert next(c.gate for c in assessment.cves if c.cve == A) == 'applies'
    banners = next(c.banners for c in read_model.contexts_of(assessment) if c.cve == A)
    exported = report.to_markdown(assessment).split(f'## `{A}`')[1].split('\n### ')[0]
    root = service.root
    service.close()
    assert cli.main(['pilot', 'leads', str(root)]) == 0
    listed = capsys.readouterr().out.split(f'\n{A} ')[1].split('\n\n')[0]
    note = f'A retained KB context names this CVE without a usable advisory card: {DISPUTED}.'
    if retained == 'disputed':
        assert banners == (note,) and f'\n> {note}\n' in exported and f'\n  {note}\n' in listed
    else:
        assert banners == () and 'retained KB context' not in exported + listed


def test_many_missing_cves_are_counted_in_bounded_lines(service):
    made = disputed(service)
    names = [f'CVE-2099-{n:07d}' for n in range(5000000, 5000040)]
    lines = tuple(f'{cve} has no advisory text in the loaded documents; no interpretation was made.'
                  for cve in names)
    publish(service, revised(made, context=made.context.model_copy(update={
        'unknowns': (*made.context.unknowns, *lines)})))
    assessment = ranked(service)
    said = [x for x in assessment.limitations if 'retained KB context' in x]
    assert len(said) == 2 and all(len(x) <= 300 for x in said)
    assert any('40 CVEs' in x and 'and 37 more' in x for x in said)
    reason = advisory_channel(assessment).reason
    assert '41 CVEs' in reason and len(reason) <= 200
