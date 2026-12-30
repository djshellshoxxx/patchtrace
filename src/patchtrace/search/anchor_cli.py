"""``patchtrace search PROJECT --anchors-from CVE-ID``: the S10 bridge on the command line.

Builds the search anchors for one CVE from the project's STORED advisories (offline; nothing is fetched), runs each
anchor changed-code first and then over everything indexed (`search.anchors`), and returns per-anchor coverage.
Anchors are hints: a hit says nothing about causation and a miss is `none` only when every group was indexed.
"""
from __future__ import annotations

from collections.abc import Callable

from patchtrace.search.errors import SearchError

AnchorSource = Callable[[object, str], tuple[object | None, list[str]]]  # (SearchService, cve) -> (AnchorSet|None, warnings)
CVE_HINT = 'the CVE must look like CVE-YYYY-NNNN'


def superseded_only(cve: str) -> str:
    return f'no current stored document lists {cve}; its anchors come from superseded revisions only'


def stored_anchors(service, cve: str) -> tuple[object | None, list[str]]:
    """The anchors of the current stored advisories that list ``cve``; ``None`` when none does. When
    only superseded revisions list it, their anchors are given and the first limitation says so."""
    from patchtrace.intelligence.anchors import anchors_for
    from patchtrace.search.wiring import snapshot_sources
    sources = getattr(service, 'sources', None) or snapshot_sources(service)
    if sources.advisories is None:
        raise SearchError('PT-SEARCH-SOURCE', 'the stored advisories are unavailable; their absence is not known')
    items, warnings = sources.advisories.advisories()
    advisories = [item for item in items if item.facts.vulnerability(cve) is not None]
    if not advisories:
        return None, list(warnings)
    current = [a for a in advisories if not a.superseded]
    found = anchors_for(cve, [a.facts for a in current or advisories])
    if not current:
        found = found.model_copy(update={'limitations': (superseded_only(cve), *found.limitations)})
    return found, list(warnings)


def run(args, out, service, source: AnchorSource | None, emit, clean) -> int:
    """Exit code: 0 coverage given, 3 absence unproven for every anchor, 4 nothing to search."""
    from patchtrace.intelligence.explain import CVE_ID
    from patchtrace.search.anchors import coverage_for, plans_for
    cve = args.anchors_from
    if not isinstance(cve, str) or len(cve) > 32 or CVE_ID.fullmatch(cve) is None:
        raise SearchError('PT-SEARCH-QUERY', CVE_HINT)
    if args.query or args.kind or args.status:
        raise SearchError('PT-SEARCH-QUERY', '--anchors-from takes no --query, --kind or --status')
    anchor_set, warnings = (source(service, cve) if source is not None
                           else stored_anchors(service.service, cve))
    anchors = tuple(anchor_set.anchors) if anchor_set is not None else ()
    withdrawn = anchor_set is not None and superseded_only(cve) in anchor_set.limitations
    if not anchors:
        why = ('no stored advisory lists this CVE; run `intelligence import` or `intelligence fetch` first'
               if anchor_set is None else 'the stored advisories give no search anchors')
        reasons = [why, *([superseded_only(cve)] if withdrawn else [])]
        emit(out, args, 'complete', {'cve': cve, 'anchors': [], 'limitations': reasons}, warnings,
             f'{cve}: {"; ".join(reasons)}')
        return 4
    if args.rebuild and not args.no_index_build:
        service.build(rebuild=True)
    build = not args.no_index_build
    rows = coverage_for(plans_for(anchor_set), lambda request: service.search(request, build=build))
    value = {a.anchor_id: a.value for a in anchors}
    items = [{'anchor_id': r.anchor_id, 'kind': r.kind, 'label': r.label, 'value': value[r.anchor_id],
              'status': r.status, 'hits': r.hits, 'unindexed': list(r.unindexed), 'reason': r.reason} for r in rows]
    lines = [f'{cve}: {len(rows)} anchor(s)', *([f'note: {superseded_only(cve)}'] if withdrawn else [])]
    lines += [f'{r.status:<13} {r.kind:<9} {clean(value[r.anchor_id])}  hits={r.hits}' for r in rows]
    result = {'cve': cve, 'anchors': items, 'limitations': list(anchor_set.limitations)}
    unproven = all(r.status in ('unknown', 'not-searchable') for r in rows)
    emit(out, args, 'partial' if unproven else 'complete', result, warnings, '\n'.join(lines))
    return 3 if unproven else 0
