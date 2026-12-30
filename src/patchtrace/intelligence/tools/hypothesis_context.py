"""``intel-tools pairs --hypothesis CVE-ID`` (CAP plan s8): the patch hypotheses of the stored advisories joined to the
pair rows through ``capa_hints``. No Qt. A hypothesis is unproven search guidance and is worded as such; the block is
context only, so it never changes the rows, their order or the exit code, and an empty one is not a negative result."""
from __future__ import annotations

import sqlite3
import threading

from ...enrichment.storage import EnrichmentStore
from ..contracts import IntelError
from ..csaf.identity import project_identities
from ..explain import build_report
from ..storage import AdvisoryStore
from . import capa_hints
from .common import display_text


def context_block(service, cve: str, rows, cancel: threading.Event) -> tuple[dict, list[str]]:
    """The additive ``hypothesis`` result and its warnings, from every stored revision: one that no longer lists the
    CVE supersedes those that do. Cancellation leaves ``cancel`` set for the caller."""
    project = service.project
    block = {'cve': cve, 'contract': capa_hints.CONTRACT, 'available': False, 'hypotheses': [], 'contexts': [],
             'limitations': list(capa_hints.LIMITATIONS)}
    warnings: list[str] = []
    try:
        advisories, warnings = AdvisoryStore(service.root, EnrichmentStore(service.store), project.id,
                                             project.revision).advisories()
        if not any(a.facts.vulnerability(cve) is not None for a in advisories):
            missing = (f'no usable stored advisory lists {cve}; some stored sources were skipped' if warnings else
                       f'no stored advisory lists {cve} (run `intelligence import` or `intelligence fetch` first)')
            return block, [*warnings, f'no hypothesis context: {missing}']
        older, newer = project_identities(project.artifacts, service.root, {'older': (), 'newer': ()}, cancel)
        report = build_report(cve, advisories, older, newer, cancel=cancel)
    except IntelError as exc:
        if exc.code != 'PT-INTEL-CANCEL':
            warnings = [*warnings, f'no hypothesis context for {cve}: {exc.code}: {exc.message}']
        return block, warnings
    except sqlite3.Error as exc:  # the message of a database error can quote stored text
        return block, [*warnings, f'no hypothesis context for {cve}: the stored advisory rows could not be read '
                       f'({type(exc).__name__})']
    superseded = [text for text in report.limitations if 'superseded' in text]
    block.update(available=True,
                 hypotheses=[h.rule_id for h in report.hypotheses.hypotheses],
                 contexts=[c.model_dump(mode='json')
                           for c in capa_hints.capability_context(report.hypotheses, rows)],
                 limitations=[*capa_hints.LIMITATIONS, *superseded])
    return block, warnings


def text_lines(block: dict, *, joinable: bool) -> list[str]:
    """Bounded terminal lines of an available block. ``joinable`` is false when the pair rows could not be compared."""
    if not block['available']:
        return []
    cve = display_text(block['cve'], 24)
    lines = [f'context: unproven hypothesis {display_text(c["rule_id"], 40)}  {display_text(c["group_id"], 80)}  '
             + display_text('; '.join(f'{o["change"]} {o["rule_id"]}' for o in c['observations']), 200)
             for c in block['contexts']]
    if not block['hypotheses']:
        head = 'no hypothesis was derived from the stored advisory'
    elif not joinable:
        head = 'unproven; the pair rows could not be compared, so nothing was joined to it'
    else:
        head = (f'unproven; {len(block["contexts"])} capability context(s) among the listed rows; context only, a '
                'missing capability change says nothing about the hypothesis')
    lines.append(f'hypothesis {cve}: {head}; whether the advisory applies to these files is not checked here')
    lines += [f'note: {display_text(text, 200)}' for text in block['limitations']
              if 'superseded' in text]
    return lines
