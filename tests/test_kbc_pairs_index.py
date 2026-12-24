"""K3/K5 glue: `kb pairs` and `kb plan` resolve pair candidates from Winbindex records saved in the offline workspace
(KB-integration-plan 7.2 pair rules, 8.1). Synthetic records; sockets denied; nothing is fetched."""
from __future__ import annotations

import copy
import dataclasses
import gzip
import json

import kbc_helpers as h
import pytest
from kbc_k1_support import no_sockets  # noqa: F401
from kbc_k3_support import NOW, Kb, write_pair
from kbc_k5_support import FIXTURES, record

from patchtrace.kbcorrelation import wiring
from patchtrace.kbcorrelation.ports import IndexPort
from patchtrace.kbcorrelation.sources.importer import import_bytes
from patchtrace.kbcorrelation.store import KbcStoreError, WorkspaceStore

pytestmark = pytest.mark.usefixtures('no_sockets')
DRV, NET = 'exampledrv.sys', 'examplenet.sys'
ARM64 = 0xAA64


@pytest.fixture
def kb(tmp_path, capsys):
    return Kb(tmp_path, capsys)


def cvrf() -> bytes:
    """The baseline month with a product name the alias catalog maps to the Winbindex key 11-24H2."""
    return h.read_fixture_bytes('cvrf-2099-Feb.json').replace(
        b'Example OS 24H2 x64', b'Windows 11 Version 24H2 for x64-based Systems')


def load_month(kb: Kb) -> None:
    raw = cvrf()
    with WorkspaceStore(kb.workspace) as ws:
        ws.add_document(import_bytes(raw, now=NOW), raw)


def save_record(kb: Kb, name: str = DRV, date: str = '2099-02-12', doc: dict | None = None, gz: bool = False) -> None:
    folder = kb.workspace / wiring.INDEX_DIR
    folder.mkdir(parents=True, exist_ok=True)
    body = json.dumps(record(name) if doc is None else doc).encode('utf-8')
    (folder / f'{name}@{date}.json{".gz" if gz else ""}').write_bytes(gzip.compress(body) if gz else body)


def investigation(kb: Kb) -> tuple[str, dict[str, str]]:
    """Investigation id and the product scope ids by label (client amd64, server)."""
    code, doc = kb.search('CVE-2099-20001')
    assert code == 0
    scopes = doc['result']['scopes']
    pick = {'client': next(s for s in scopes if s['family'] == 'windows-client' and s['architecture'] == 'amd64'),
            'server': next(s for s in scopes if s['family'] == 'windows-server')}
    return doc['result']['investigation_id'], {k: v['scope_id'] for k, v in pick.items()}


@pytest.fixture
def ready(kb):
    load_month(kb)
    return kb, *investigation(kb)


# ---------------------------------------------------------------------------------------------------- kb pairs

def test_changed_in_kb_gives_a_grade_a_pending_pair_and_skipped_entries_make_it_partial(ready):
    kb, inv, scopes = ready
    save_record(kb)
    code, doc, _ = kb('pairs', inv, '--product', scopes['client'], '--file', DRV)
    (pair,) = doc['result']['pairs']
    assert (code, doc['status']) == (3, 'partial') and doc['result']['skipped_rows'] == 3
    assert (pair['grade'], pair['bytes_state'], pair['lineage_state']) == ('A', 'pending', 'index-adjacent')
    assert pair['older_sha256'] == 'c' * 64 and pair['newer_sha256'] == 'd' * 64
    assert 'INDEX_GAP' in pair['reason_codes'] and doc['warnings']


def test_mixed_native_wow64_rows_keep_native_pair_and_raw_record(ready):
    kb, inv, scopes = ready
    document = record(DRV)
    for native, wow in [('c' * 64, '0' * 64), ('d' * 64, '1' * 64)]:
        document[wow] = copy.deepcopy(document[native])
        document[wow]['fileInfo'].update(sha256=wow, machineType=0x14C)
    save_record(kb, DRV, doc=document)
    source = kb.workspace / wiring.INDEX_DIR / f'{DRV}@2099-02-12.json'
    before = source.read_bytes()
    code, out, _ = kb('pairs', inv, '--product', scopes['client'], '--file', DRV)
    (pair,) = out['result']['pairs']
    assert code == 3 and out['result']['skipped_rows'] == 4
    assert pair['grade'] == 'A' and pair['changed_in_kb'] == 'yes'
    assert (pair['older_sha256'], pair['newer_sha256']) == ('c' * 64, 'd' * 64)
    assert source.read_bytes() == before
    rows, _ = wiring.WorkspaceFileIndex(kb.workspace).rows(DRV, '11-24H2')
    assert any(row.sha256 == '1' * 64 and row.machine == 'x86' for row in rows)


def test_a_clean_record_is_complete_and_names_the_confounding_window(ready):
    kb, inv, scopes = ready
    save_record(kb, NET)
    code, doc, _ = kb('pairs', inv, '--product', scopes['client'], '--file', NET)
    (pair,) = doc['result']['pairs']
    assert (code, doc['status'], doc['result']['skipped_rows']) == (0, 'complete', 0)
    assert pair['changed_in_kb'] == 'no' and pair['window'] == ['KB5097000', 'KB5098000']
    assert 'WINDOW_CONFOUNDED' in pair['reason_codes']


@pytest.mark.parametrize('unavailable_variant', [False, True])
def test_variants_are_visible_and_require_explicit_cli_plan_and_acquisition_choice(ready, unavailable_variant):
    kb, inv, scopes = ready
    document = record(DRV)
    document['f' * 64] = copy.deepcopy(document['d' * 64])
    document['f' * 64]['fileInfo']['sha256'] = 'f' * 64
    if unavailable_variant:
        del document['f' * 64]['fileInfo']['lastSectionVirtualAddress']
    save_record(kb, DRV, doc=document)
    flags = ('--product', scopes['client'], '--file', DRV)
    code, out, _ = kb('pairs', inv, *flags)
    assert code == 3  # the authored fixture also retains its two original rejected index entries
    (resolution,) = out['result']['resolutions']
    assert resolution['ambiguous'] and not resolution['truncated']
    assert resolution['changed_in_kb'] == 'unknown' and '--pair' in resolution['note']
    viable = [pair for pair in out['result']['pairs'] if pair['grade'] != 'X']
    assert len(viable) == (1 if unavailable_variant else 2)
    assert '--pair' in kb('pairs', inv, *flags, as_json=False)[1]
    for verb, extra in [('plan', ()), ('acquire', ('--project', str(kb.workspace.parent / 'ambiguous-project')))]:
        code, refused, _ = kb(verb, inv, *flags, *extra)
        assert code == 2 and 'PT-KBC-INPUT' in refused['error'] and '--pair' in refused['error']
    assert not (kb.workspace.parent / 'ambiguous-project').exists()
    code, planned, _ = kb('plan', inv, *flags, '--pair', viable[0]['pair_id'][:12])
    assert code == 0 and planned['result']['pair']['pair_id'] == viable[0]['pair_id']


def test_the_selected_product_and_entered_names_come_from_earlier_steps(ready):
    kb, inv, scopes = ready
    save_record(kb, NET)
    assert kb('components', inv, '--product', scopes['client'], '--file', NET)[0] == 0
    code, doc, _ = kb('pairs', inv)  # no flags: the product and name are the investigation's
    assert code == 0 and doc['result']['pairs'][0]['file_name'] == NET


def test_legacy_product_identity_is_retained_but_cannot_resolve_current_pairs(kb, monkeypatch):
    from patchtrace.kbcorrelation import products
    from patchtrace.kbcorrelation.contracts import domain_id

    def legacy_id(facts):
        informative = facts.family != 'unknown' and facts.release is not None and not facts.conflicts
        return domain_id('kbc.scope', 1, {
            'family': facts.family, 'release': facts.release, 'architecture': facts.architecture,
            'channel': facts.channel, 'edition': facts.edition, 'build': None,
            'name': None if informative else facts.name_key})

    with monkeypatch.context() as previous:
        previous.setattr(products, 'scope_id_for', legacy_id)
        load_month(kb)
        inv, scopes = investigation(kb)
        assert kb('components', inv, '--product', scopes['client'], '--file', NET)[0] == 0
        older, newer = write_pair(kb.workspace.parent)
        project = kb.workspace.parent / 'legacy-project'
        assert kb('import-pair', inv, '--older', str(older), '--newer', str(newer),
                  '--project', str(project))[0] == 0
        old_export = kb.workspace.parent / 'legacy-before.json'
        assert kb('export', str(project), str(old_export))[0] == 0
    save_record(kb, NET)
    with WorkspaceStore(kb.workspace) as ws:
        before = ws.current_revision(inv).model_dump_json()
    code, doc, _ = kb('products', inv)
    assert code == 2 and 'repeat the search' in doc['error']
    assert 'no product' not in doc['error']
    code, doc, _ = kb('pairs', inv, '--product', scopes['client'], '--file', NET)
    assert code != 0 and 'repeat the search' in str(doc)
    with WorkspaceStore(kb.workspace) as ws:
        assert ws.current_revision(inv).model_dump_json() == before
    after_export = kb.workspace.parent / 'legacy-after.json'
    assert kb('export', str(project), str(after_export))[0] == 0
    assert after_export.read_bytes() == old_export.read_bytes()
    assert json.loads(after_export.read_bytes())['scope_id'] == scopes['client']
    # A new explicit search returns the corrected scope and can resolve the retained index bytes.
    fresh, current = investigation(kb)
    assert current['client'] != scopes['client']
    code, doc, _ = kb('pairs', fresh, '--product', current['client'], '--file', NET)
    assert code == 0 and doc['result']['pairs']


RTM = 'Windows 10 for x64-based Systems'
# The scope id origin/main 882d1ca0 (alias catalog 1) derived for RTM: no release, no key, so the name is in the id.
RTM_CATALOG_1_SCOPE_ID = '7e6607cf3e2b0f5589edb1f90b1c4404bcc9ffc276974f557571dec6fdb389a3'


def test_kba08_stored_investigation_on_a_rekeyed_product_must_repeat_the_search(kb, monkeypatch):
    """Alias catalog 2 keys the release-less Windows 10 name (audit KBA-08). An investigation stored under catalog 1
    keeps its name-keyed scope id, is refused with the refresh instruction and is never rebound; a new search gets
    the keyed scope and resolves against the bare ``1507`` key Winbindex uses."""
    from patchtrace.kbcorrelation import alias_catalog, products

    current = products.derive

    def catalog_1(name, **hints):
        facts = current(name, **hints)
        rekeyed = facts.name_key == RTM.lower()
        return dataclasses.replace(facts, release=None, winbindex_key=None) if rekeyed else facts

    raw = h.read_fixture_bytes('cvrf-2099-Feb.json').replace(b'Example OS 24H2 x64', RTM.encode('ascii'))
    with monkeypatch.context() as previous:
        previous.setattr(products, 'derive', catalog_1)
        previous.setattr(alias_catalog, 'ALIAS_CATALOG_VERSION', 1)
        with WorkspaceStore(kb.workspace) as ws:
            ws.add_document(import_bytes(raw, now=NOW), raw)
        inv, scopes = investigation(kb)
    assert scopes['client'] == RTM_CATALOG_1_SCOPE_ID
    save_record(kb, NET, doc=json.loads(json.dumps(record(NET)).replace('"11-24H2"', '"1507"')))
    with WorkspaceStore(kb.workspace) as ws:
        before = ws.current_revision(inv).model_dump_json()
    code, doc, _ = kb('products', inv)
    assert code == 2 and 'repeat the search' in doc['error'] and 'no product' not in doc['error']
    code, doc, _ = kb('pairs', inv, '--product', scopes['client'], '--file', NET)
    assert code != 0 and 'repeat the search' in str(doc)
    with WorkspaceStore(kb.workspace) as ws:
        assert ws.current_revision(inv).model_dump_json() == before
    fresh, rekeyed = investigation(kb)
    assert rekeyed['client'] != scopes['client'] and rekeyed['server'] == scopes['server']
    code, doc, _ = kb('pairs', fresh, '--product', rekeyed['client'], '--file', NET)
    assert code == 0 and doc['result']['pairs']


def test_newest_record_wins_and_gzip_is_read(ready):
    kb, inv, scopes = ready
    stale = record(NET)
    stale.clear()  # an older, empty record must lose to the newer one
    save_record(kb, NET, '2098-01-01', stale)
    save_record(kb, NET, '2099-02-12', gz=True)
    code, doc, _ = kb('pairs', inv, '--product', scopes['client'], '--file', NET)
    assert code == 0 and len(doc['result']['pairs']) == 1


def test_no_saved_records_keeps_the_offline_unavailable_answer(ready):
    kb, inv, scopes = ready
    code, doc, _ = kb('pairs', inv)
    assert (code, doc['status'], doc['result']['pairs']) == (4, 'unavailable', [])
    assert 'import-pair' in doc['result']['reason'] or 'not available offline' in doc['result']['reason']


def test_a_file_without_a_record_is_named_and_is_not_a_negative(ready):
    kb, inv, scopes = ready
    save_record(kb, NET)
    code, doc, _ = kb('pairs', inv, '--product', scopes['client'], '--file', DRV)
    assert (code, doc['status']) == (4, 'unavailable')
    assert doc['result']['files_without_record'] == [DRV] and doc['result']['pairs'] == []


def test_server_scope_is_a_stated_gap_not_an_empty_answer(ready):
    kb, inv, scopes = ready
    save_record(kb)
    code, doc, _ = kb('pairs', inv, '--product', scopes['server'], '--file', DRV)
    (res,) = doc['result']['resolutions']
    assert code == 4 and res['blockers'] == ['SERVER_NOT_COVERED'] and 'Server-only' in res['note']


def test_scope_without_an_index_key_is_not_guessed(kb):
    raw = h.read_fixture_bytes('cvrf-2099-Feb.json')  # "Example OS" has no Winbindex key
    with WorkspaceStore(kb.workspace) as ws:
        ws.add_document(import_bytes(raw, now=NOW), raw)
    save_record(kb)
    inv, scopes = investigation(kb)
    code, doc, _ = kb('pairs', inv, '--product', scopes['client'], '--file', DRV)
    assert code == 4 and doc['result']['resolutions'][0]['blockers'] == ['NO_NEWER']


@pytest.mark.parametrize('argv,needle', [([], 'Choose the product'), (['--product', 'f' * 64], 'not one of the products'),
                                         (['--product', '{client}', '--file', 'bad/x.sys'], 'directory part')],
                         ids=['no-product', 'wrong-product', 'bad-name'])
def test_input_errors_are_exit_2(ready, argv, needle):
    kb, inv, scopes = ready
    save_record(kb)
    code, doc, err = kb('pairs', inv, *[a.format(**scopes) for a in argv])
    assert code == 2 and needle in doc['error'] and err.startswith('error:')


@pytest.mark.parametrize('products,said', [
    ([h.PRODUCT_CLIENT, h.PRODUCT_ARM], 'Choose the product and architecture of the files you are analyzing.'),
    ([h.PRODUCT_CLIENT], 'Choose the product and architecture of the files you are analyzing.'),
    ([], 'No product is listed for this investigation, so there is none to choose.')], ids=['two', 'one', 'none'])
@pytest.mark.parametrize('verb', ['components', 'pairs', 'plan'])
def test_a_missing_product_is_asked_for_without_a_count_that_does_not_hold(kb, verb, products, said):
    """One listed product is not "several", and with none there is nothing to choose."""
    raw = h.render_json(h.cvrf_document([h.vulnerability('CVE-2099-20001', 'T', remediations=[
        h.remediation(2, h.KB_CLIENT, products or [h.PRODUCT_CLIENT])])]))
    with WorkspaceStore(kb.workspace) as ws:
        ws.add_document(import_bytes(raw, now=NOW), raw)
    save_record(kb)
    _, found = kb.search(h.KB_CLIENT if products else 'KB5000042')
    assert len(found['result']['scopes']) == len(products)
    code, out, _ = kb(verb, found['result']['investigation_id'])
    assert (code, out['error']) == (2, f'PT-KBC-INPUT: {said}')


def test_without_a_file_name_the_answer_is_the_kb7_text(ready):
    kb, inv, scopes = ready
    save_record(kb)
    code, doc, _ = kb('pairs', inv, '--product', scopes['client'])
    assert code == 4 and doc['result']['reason'] == 'no file name'


WINDOWS = 'Windows 11 Version 24H2 for x64-based Systems'
NO_FIX_ROW = 'this CVE has no current fix row for this product that could be used'
DISPUTED_ROWS = 'every current fix row that was found for this CVE and product is disputed'


@pytest.mark.parametrize('saved', [True, False], ids=['record', 'no-record'])
@pytest.mark.parametrize('state,why', [
    ('disputed', DISPUTED_ROWS), ('disputed-only', DISPUTED_ROWS), ('mention', NO_FIX_ROW),
    ('superseded', NO_FIX_ROW)], ids=['disputed', 'disputed-only', 'mention', 'superseded'])
def test_a_cve_without_an_undisputed_fix_row_says_why_there_is_no_pair(kb, state, why, saved):
    """The rows of a CVE lead name its KBs. When the selected product has none, whether or not another product
    has a fix row, "pairs", "plan" and "acquire" state the reason for this product. Without a saved file-index
    record they do not name the index as what is missing, because it would not help."""
    cve, client, arm = 'CVE-2099-20001', h.PRODUCT_CLIENT, h.PRODUCT_ARM
    fixed = {'disputed': [client, arm], 'disputed-only': [client]}.get(state, [arm])
    rows = [h.remediation(2, h.KB_CLIENT, fixed)]
    if state == 'mention':
        rows.append(h.remediation(5, f'Known issue {h.KB_CLIENT}', [client]))
    months = [h.cvrf_document([h.vulnerability(cve, 'T', remediations=rows, product_statuses={
        'Not affected': [client]} if why == DISPUTED_ROWS else None)])]
    if state == 'superseded':
        both = h.remediation(2, h.KB_CLIENT, [client, arm])
        months.append(h.cvrf_document([h.vulnerability(cve, 'T', remediations=[both])]))
        months[1]['document']['current_release_date'] = '2099-02-01'
    with WorkspaceStore(kb.workspace) as ws:
        for value in months:
            raw = h.render_json(value).replace(b'Example OS 24H2 x64', WINDOWS.encode())
            ws.add_document(import_bytes(raw, now=NOW), raw)
    if saved:
        save_record(kb)
    _, found = kb.search(cve)
    product, = [s['scope_id'] for s in found['result']['scopes'] if s['display_name'] == WINDOWS]
    inv = found['result']['investigation_id']
    for files in (('--file', DRV), ()):  # a file name cannot help, so the answer does not ask for one
        for verb in (('pairs',), ('plan',), ('acquire', '--project', str(kb.workspace.parent / 'P'))):
            argv = (verb[0], inv, *verb[1:], '--product', product, *files)
            code, out, _ = kb(*argv)
            assert (code, out['status'], out['result']['pairs']) == (4, 'unavailable', [])
            assert out['result']['reason'] == 'no KB with a usable fix row'
            text = kb(*argv, as_json=False)[1]
            assert f'No KB is taken from {cve} for {WINDOWS}' in text and why in text
    selected = kb('search', cve, '--offline', '--investigation', inv, '--product', product)[0]
    assert selected == (4 if state == 'disputed-only' else 0)
    assert kb('pairs', inv)[1]['result']['reason'] == 'no KB with a usable fix row'  # the recorded product
    _, named = kb.search(h.KB_CLIENT)  # a KB that the analyst names keeps its files, as the text says
    _, out, _ = kb('pairs', named['result']['investigation_id'], '--product', product, '--file', DRV)
    if not saved:
        assert out['result']['reason'] == 'file index not available offline'
        return
    assert out['result']['pairs'] and out['result']['resolutions'][0]['kb'] == h.KB_CLIENT


def test_a_fix_row_in_a_month_that_was_not_searched_names_no_kb(kb):
    """The answer keeps the scope of the search: the February file only mentions the KB, and March was not searched."""
    cve, client = 'CVE-2099-20001', h.PRODUCT_CLIENT
    for month, row in (('2099-Feb', h.remediation(5, f'Known issue {h.KB_CLIENT}', [client])),
                       ('2099-Mar', h.remediation(2, h.KB_CLIENT, [client]))):
        raw = h.render_json(h.cvrf_document([h.vulnerability(cve, 'T', remediations=[row])], release_id=month))
        with WorkspaceStore(kb.workspace) as ws:
            ws.add_document(import_bytes(raw, now=NOW), raw)
    save_record(kb)
    reasons = {}
    for months in ('2099-Feb', '2099-Mar', '2099-Feb,2099-Mar'):
        _, found = kb.search(cve, '--months', months)
        product, = [s['scope_id'] for s in found['result']['scopes']]
        _, out, _ = kb('pairs', found['result']['investigation_id'], '--product', product, '--file', DRV)
        reasons[months] = out['result'].get('reason')
    assert reasons == {'2099-Feb': 'no KB with a usable fix row', '2099-Mar': None, '2099-Feb,2099-Mar': None}


@pytest.mark.parametrize('saved', [True, False], ids=['record', 'no-record'])
def test_a_product_that_the_lead_does_not_list_gets_no_answer_about_its_rows(kb, saved):
    """Another CVE of the document names the product, so the index knows it; this lead does not list it."""
    cve, client, arm = 'CVE-2099-20001', h.PRODUCT_CLIENT, h.PRODUCT_ARM
    raw = h.render_json(h.cvrf_document([
        h.vulnerability(cve, 'T', remediations=[h.remediation(2, h.KB_CLIENT, [client])]),
        h.vulnerability('CVE-2099-20002', 'T', remediations=[h.remediation(2, h.KB_CLIENT, [arm])])]))
    with WorkspaceStore(kb.workspace) as ws:
        ws.add_document(import_bytes(raw, now=NOW), raw)
    if saved:
        save_record(kb)
    _, found = kb.search(cve)
    listed = {s['scope_id'] for s in found['result']['scopes']}
    unlisted, = {s['scope_id'] for s in kb.search('CVE-2099-20002')[1]['result']['scopes']} - listed
    code, out, _ = kb('pairs', found['result']['investigation_id'], '--product', unlisted, '--file', DRV)
    if saved:
        assert code == 2 and 'not one of the products' in out['error']
    else:
        assert (code, out['result']['reason']) == (4, 'file index not available offline')


def test_a_cve_with_a_fix_row_still_needs_the_file_index(kb):
    """Without a record, only a selected product without a KB changes the answer; an unchosen or unlisted product
    keeps it."""
    load_month(kb)
    _, found = kb.search('CVE-2099-20001')
    inv = found['result']['investigation_id']
    chosen = [('--product', s['scope_id']) for s in found['result']['scopes']]
    assert chosen
    for flags in ((), *chosen, ('--product', 'f' * 64)):
        code, out, _ = kb('pairs', inv, *flags)
        assert (code, out['result']['reason']) == (4, 'file index not available offline')


def test_pairs_does_not_advance_the_investigation(ready):
    kb, inv, scopes = ready
    save_record(kb, NET)
    kb('pairs', inv, '--product', scopes['client'], '--file', NET)
    with WorkspaceStore(kb.workspace) as ws:
        rev = ws.current_revision(inv)
    assert rev.selected_scope_id is None and rev.state == 'METADATA_READY'


# ---------------------------------------------------------------------------------------------------- kb plan

def test_plan_previews_the_first_unblocked_pair_without_any_request(ready):
    kb, inv, scopes = ready
    save_record(kb, NET)
    code, doc, _ = kb('plan', inv, '--product', scopes['client'], '--file', NET)
    plan = doc['result']['plan']
    assert code == 0 and plan['network_requests'] == 0 and plan['consent_required'] is True
    assert plan['older_sha256'] == '1' * 64 and plan['newer_sha256'] == '2' * 64
    text = kb('plan', inv, '--product', scopes['client'], '--file', NET, as_json=False)[1]
    assert 'No request is planned or made' in text


def test_plan_accepts_a_pair_id_prefix_and_rejects_an_unknown_one(ready):
    kb, inv, scopes = ready
    save_record(kb, NET)
    flags = ('--product', scopes['client'], '--file', NET)
    pair_id = kb('pairs', inv, *flags)[1]['result']['pairs'][0]['pair_id']
    assert kb('plan', inv, '--pair', pair_id[:12], *flags)[1]['result']['plan']['pair_id'] == pair_id
    code, doc, _ = kb('plan', inv, '--pair', 'ffffffffffff', *flags)
    assert code == 2 and 'not a candidate' in doc['error']


def test_plan_of_a_blocked_pair_is_exit_2_with_the_reason_text(ready):
    kb, inv, scopes = ready
    doc = record(DRV)
    del doc['d' * 64]['fileInfo']['lastSectionVirtualAddress']
    save_record(kb, DRV, doc=doc)
    flags = ('--product', scopes['client'], '--file', DRV)
    pair_id = kb('pairs', inv, *flags)[1]['result']['pairs'][0]['pair_id']
    code, out, _ = kb('plan', inv, '--pair', pair_id, *flags)
    assert code == 2 and out['result']['pair']['grade'] == 'X' and out['result']['plan'] is None
    assert 'Only a delta payload' in out['error']


def test_only_other_machine_rows_report_arch_and_cannot_be_planned(ready):
    kb, inv, scopes = ready
    document = record(DRV)
    for entry in document.values():
        entry['fileInfo']['machineType'] = ARM64
    save_record(kb, DRV, doc=document)
    flags = ('--product', scopes['client'], '--file', DRV)
    _, out, _ = kb('pairs', inv, *flags)
    assert out['result']['pairs'] == []
    (resolution,) = out['result']['resolutions']
    assert resolution['blockers'] == ['ARCH'] and resolution['changed_in_kb'] == 'unknown'
    assert 'arm64' in resolution['note']
    code, out, _ = kb('plan', inv, *flags)
    assert code == 4 and out['result']['plan'] is None


def test_plan_without_candidates_is_unavailable(ready):
    kb, inv, scopes = ready
    save_record(kb, NET)
    code, doc, _ = kb('plan', inv, '--product', scopes['server'], '--file', NET)
    assert (code, doc['status']) == (4, 'unavailable') and doc['result']['plan'] is None


# ---------------------------------------------------------------------------------------------------- wiring

def test_workspace_file_index_is_an_index_port_returning_json_mappings(tmp_path):
    folder = tmp_path / wiring.INDEX_DIR
    folder.mkdir()
    (folder / f'{DRV}@2099-02-12.json').write_bytes((FIXTURES / f'{DRV}.json').read_bytes())
    index = wiring.WorkspaceFileIndex(tmp_path)
    assert isinstance(index, IndexPort) and index.available() and index.has_record(DRV)
    mappings = index.rows_for(DRV, '11-24H2')
    assert mappings and all(isinstance(m, dict) for m in mappings)
    json.dumps(mappings)  # JSON-compatible: no sibling type leaks across the port
    rows, skipped = index.rows(DRV, '11-24H2')
    assert rows and skipped == 3
    assert index.rows_for(NET, '11-24H2') == [] and not index.has_record(NET)


@pytest.mark.parametrize('body,code', [(b'{not json', 'PT-KBC-SOURCE'), (b'[]', 'PT-KBC-SOURCE')],
                         ids=['bad-json', 'not-object'])
def test_a_damaged_record_is_a_typed_error(tmp_path, body, code):
    folder = tmp_path / wiring.INDEX_DIR
    folder.mkdir()
    (folder / f'{DRV}@2099-02-12.json').write_bytes(body)
    with pytest.raises(KbcStoreError) as caught:
        wiring.WorkspaceFileIndex(tmp_path).rows_for(DRV, '11-24H2')
    assert caught.value.code == code


def test_an_empty_workspace_has_no_index(tmp_path):
    assert not wiring.WorkspaceFileIndex(tmp_path).available()


def test_explicit_title_filename_survives_component_selection_and_reopening(kb):
    doc = json.loads(cvrf())
    doc['vulnerabilities'][0]['title'] = 'Synthetic flaw in ExampleDrv.sys'
    raw = json.dumps(doc).encode('utf-8')
    with WorkspaceStore(kb.workspace) as ws:
        ws.add_document(import_bytes(raw, now=NOW), raw)
    inv, scopes = investigation(kb)
    save_record(kb)
    code, title_only, _ = kb('components', inv, '--product', scopes['client'])
    assert code == 4 and title_only['result']['state'] == 'NEEDS_FILENAME'
    assert title_only['result']['hints'][0]['tier'] == 'D'
    assert kb('pairs', inv)[1]['result']['reason'] == 'no file name'
    code, selected, _ = kb('components', inv, '--file', 'ExampleDrv.SYS')
    assert code == 0 and selected['result']['state'] == 'COMPONENTS_READY'
    hint, = selected['result']['hints']
    assert hint['tier'] == 'E' and len(hint['reasons']) == 2 and hint['claim_refs']
    assert hint['changed_in_kb'] == 'unknown'
    # Each CLI call constructs a new service/store. Product and explicit filename come from persisted decisions.
    code, pairs, _ = kb('pairs', inv)
    assert code == 3  # the synthetic index reports skipped rows
    pair, = pairs['result']['pairs']
    assert pair['file_name'] == DRV
    assert pair['older_sha256'] == 'c' * 64 and pair['newer_sha256'] == 'd' * 64
    assert pair['bytes_state'] == 'pending'
