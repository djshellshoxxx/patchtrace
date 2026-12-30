"""``patchtrace export`` (SPEC-50 section 8). Headless: no Qt. Output is the ``enrichment-cli/1`` envelope.

With ``--json`` stdout carries one document whose ``result`` is the ``ExportManifest``. Exit codes: 0 exported; 2 invalid
arguments or an unopenable project; 3 export failure; 4 nothing to export (the project has no matches); 5 cancelled.
No network is used. The sections are read from the project's stored producers by ``report2.adapters`` (a producer that
fails is listed under ``unknowns`` in the report and never stops the export). The stored ranking of the default profile is
exported like in the desktop; when it is stale or unreadable the output says so (v2: also ``unknowns``).
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path

from ..cli import ENVIRONMENT, _open
from ..cli_commands import CANCELLED, NO_RESULTS, OK, RUNTIME, CliError, emit
from . import options as options_module

SUMMARY = 'export a project as a report (json, md, html; report/1 or report/2)'


def add_parser(sub) -> argparse.ArgumentParser:
    parser = sub.add_parser('export', help=SUMMARY)
    parser.add_argument('project', type=Path)
    parser.add_argument('--format', choices=('json', 'md', 'html'), default='json')
    parser.add_argument('--report-version', type=int, choices=(1, 2), default=1)
    parser.add_argument('--profile', choices=('local', 'share'), default='local')
    parser.add_argument('--include-code', action='store_true', help='include decompiled code and assembly')
    parser.add_argument('--include-notes', action=argparse.BooleanOptionalAction, default=None,
                        help='include analyst notes (default: on for local, off for share)')
    parser.add_argument('--finding', action='append', default=None, metavar='ID', help='export only this finding')
    parser.add_argument('--out', type=Path, required=True, metavar='PATH')
    parser.add_argument('--include-ordinal-index', action='store_true',
                        help='report/2: add the 0..83 ordinal evidence index (an uncalibrated triage aid)')
    parser.add_argument('--urls', choices=('text', 'defanged', 'removed'), default=None,
                        help='report/2: how web addresses are written (default: text, share: defanged)')
    parser.add_argument('--json', action='store_true', help='emit exactly one JSON document on stdout')
    return parser


def _stored_ranking(service) -> tuple[dict | None, list[str]]:
    """(the ranking as the desktop hands it to the exporter, or None; why a stored ranking is not exported).

    Only the current ranking of the default profile, which is what the desktop shows without a chosen profile."""
    from ..enrichment import pipeline
    from ..enrichment.profiles import DEFAULT_PROFILE, profile_digest
    from ..enrichment.storage import EnrichmentStore
    from .adapters import _has_enrichment
    if not _has_enrichment(service):  # the store creates its tables on first use; an export only reads
        return None, []
    try:
        store = EnrichmentStore(service.store)
        result, _sets, reason = pipeline.load_default(store, service.project)
        if result is None and not reason and store.entries('pipeline'):
            reason = 'the stored rankings use other settings than the default profile; none is exported.'
    except Exception as exc:  # noqa: BLE001 - an unreadable row costs the ranking, never the export
        return None, [f'change_ranking: the stored ranking could not be read ({type(exc).__name__}); it is left out.']
    if result is None:
        return None, [f'change_ranking: {reason}'] if reason else []
    return {'ranking': result.model_dump(mode='json'), 'stale': False,
            'profile': {'name': DEFAULT_PROFILE.name, 'digest': profile_digest(DEFAULT_PROFILE)}}, []


def run(args, cancel) -> int:
    from ..reports import ExportError
    try:
        chosen = options_module.resolve(
            report_version=args.report_version, profile=args.profile, include_code=args.include_code,
            include_notes=args.include_notes, urls=args.urls, include_ordinal_index=args.include_ordinal_index)
    except ValueError as exc:
        raise CliError(ENVIRONMENT, str(exc)) from None
    service = _open(args.project)
    try:
        if not service.project.matches:
            emit(args, 'export', 'no-results', None, [], 'Nothing to export: no matches yet.')
            return NO_RESULTS
        if cancel.is_set():
            emit(args, 'export', 'cancelled', None, [], '')
            return CANCELLED
        try:
            ranking, warnings = _stored_ranking(service)
            extra = {}
            if chosen.report_version == 2:
                from .adapters import collect_from_service
                sections = collect_from_service(service)
                sections = replace(sections, unknowns=(*warnings, *sections.unknowns))
                extra = {'report_version': 2, 'redaction': chosen.profile, 'sections': sections}
            manifest = service.export_report(args.format, args.out, include_code=chosen.include_code,
                                             include_notes=chosen.include_notes, finding_ids=args.finding,
                                             enrichment=ranking, **extra)
        except ExportError as exc:
            raise CliError(RUNTIME, f'Export failed: {exc}. The previous file, if any, is unchanged.') from None
    finally:
        service.close()
    digest = f'; content digest {manifest.content_digest}' if manifest.content_digest else ''
    emit(args, 'export', 'complete', manifest.model_dump(mode='json'), warnings,
         f'Exported report/{manifest.report_version} ({args.format}) to {args.out}; '
         f'sha256 {manifest.sha256}{digest}')
    return OK
