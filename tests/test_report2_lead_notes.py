"""What the analysis report says about leads it omits, and beside a gate that applies. SYNTHETIC data; offline."""
from __future__ import annotations

import kbc_helpers as h
import pytest
from kbc_conflict_support import csaf, cvrf
from pilot_freshness_support import put_current
from test_pilot_kb_context import import_csaf
from test_pilot_kb_context_cards import offline, retain, service  # noqa: F401
from test_pilot_kb_missing_card_reasons import CHECKED, DISPUTED, carded_conflict

from patchtrace.pilot.why import RETAINED_CONFLICT, RETAINED_COPY
from patchtrace.report2.adapters import collect_from_service

A, B, CLIENT = h.CVE_A, h.CVE_B, h.PRODUCT_CLIENT


@pytest.mark.parametrize('retained', ['disputed', 'card and conflict', 'undisputed'])
def test_the_report_states_the_dispute_beside_a_gate_that_applies(service, retained):  # noqa: F811
    if retained == 'disputed':
        retain(service, cvrf([CLIENT]), csaf(not_affected=[CLIENT]))
    elif retained == 'card and conflict':
        carded_conflict(service)
    else:
        retain(service, cvrf([CLIENT]))
    import_csaf(service)
    put_current(service)
    found = [x.statement for x in collect_from_service(service).leads if f'advisory {A}' in x.statement]
    assert found and all('gate applies' in x for x in found)
    note = {'disputed': RETAINED_COPY.format(reason=f'{DISPUTED} {CHECKED} is disputed'),
            'card and conflict': RETAINED_CONFLICT}.get(retained)
    if note:
        assert all(f'gate applies ({note.rstrip(".")});' in x for x in found)
    else:
        assert not any('disput' in x or 'disagree' in x for x in found)


def test_the_report_names_the_input_that_made_the_leads_stale(service):  # noqa: F811
    import_csaf(service)
    put_current(service)
    retain(service, cvrf([CLIENT], cve=B))
    sections = collect_from_service(service)
    assert sections.leads is None
    line, = (u for u in sections.unknowns if u.startswith('leads: '))
    assert 'stale (inputs-changed: ' in line and 'the retained KB context' in line and 'leads omitted' in line
