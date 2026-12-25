"""A real project for the live evidence backend (`rules.live`): the SYNTHETIC `capa-api` images, an imported Ghidriff
document of their four changed functions, and the stored runs of the three tools as `intel-tools run` would store them. The
capa documents are the recorded ones of these images; the FLOSS and Detect It Easy evidence is authored here (their recorded
documents are of other images). No tool, engine or build is started, so nothing here is live evidence."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

import rules_fixtures as rf
from intel_tools_support import golden

from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.evidence import build_context
from patchtrace.intelligence.tools import capa
from patchtrace.intelligence.tools.common import (
    DEFAULT_LIMITS,
    EnvironmentEvidence,
    EvidenceLink,
    StringEvidence,
    ToolEvidenceSet,
    ToolManifest,
    ToolRun,
    cache_key,
    config_digest,
)
from patchtrace.intelligence.tools.store import ToolStore, write_raw
from patchtrace.models import AnalysisRun, Finding, Hypothesis, InterpretationRun
from patchtrace.service import ProjectService

ENGINES = ('floss', 'capa', 'diec')
PROFILES = {'floss': 'context', 'capa': 'basic', 'diec': 'context'}
VERSIONS = {'floss': '3.1.1', 'capa': '9.4.0', 'diec': '3.10'}
STRINGS = (b'GetComputerNameA', b'PATCHTRACE_SYNTHETIC', b'TerminateProcess', b'GetEnvironmentVariableA', b'WriteFile')
# name -> (older RVA, newer RVA) of the changed functions, as in `rules_fixtures.capa_world`
CHANGED = {'main': (0x1000, 0x1000), 'log': (0x108b, 0x1096), 'env': (None, 0x1030), 'term': (0x104d, None)}
SAME = ((0x1030, 0x1053), (0x1065, 0x1070), (0x108e, 0x10bc))


def _function(name: str, rva: int, code: str, called=()) -> dict:
    return {'name': name, 'fullname': name, 'address': f'{rf.BASE + rva:x}', 'code': code, 'calling': [],
            'called': list(called), 'sig': f'int {name}(void)'}


def capa_document(hashes: Mapping[str, str]) -> dict:
    """The Ghidriff document of the `capa-api` pair: `main` and `log` modified (each by a call), `env` added, `term`
    removed, three functions unchanged."""
    def modified(name, older, newer, old_call, new_call):
        return {'old': _function(name, CHANGED[name][0], older, old_call),
                'new': _function(name, CHANGED[name][1], newer, new_call),
                'diff_type': ['code', 'address'], 'ratio': 0.9, 'match_types': ['SymbolsHash']}
    pairs = (*SAME, CHANGED['main'], CHANGED['log'])
    return {'old_meta': {'Executable SHA256': hashes['older']}, 'new_meta': {'Executable SHA256': hashes['newer']},
            'functions': {
                'added': [_function('env', 0x1030, 'void env(void) { GetEnvironmentVariableA(name, buffer, 16); }',
                                    ['GetEnvironmentVariableA'])],
                'deleted': [_function('term', 0x104d, 'void term(void) { TerminateProcess(-1, 0); }',
                                      ['TerminateProcess'])],
                'modified': [
                    modified('log', 'int log(void) { return 0; }',
                             'int log(void) { WriteFile(-11, message, 8, 0, 0); return 0; }', [], ['WriteFile']),
                    modified('main', 'int main(void) { host(); term(); return 0; }',
                             'int main(void) { env(); host(); return 0; }', ['host', 'term'], ['env', 'host'])]},
            'matches': {'address_matches': {f'{rf.BASE + old:x}': [[f'{rf.BASE + new:x}', ['SymbolsHash']]]
                                            for old, new in pairs}}, 'stats': {}}


def analysed(service: ProjectService, document: dict, scratch: Path) -> None:
    raw = scratch / 'ghidriff.json'
    raw.write_text(json.dumps(document), encoding='utf-8')
    service.apply_analysis(raw, AnalysisRun(status='completed', backend='synthetic', backend_version='1',
                                            settings={'synthetic': True}))


class World:
    """The open project and what tests change in it. `ids` maps the function names of `CHANGED` to match ids."""

    def __init__(self, bench: rf.Bench, scratch: Path):
        self.bench, self.scratch = bench, scratch
        scratch.mkdir()
        for side in rf.SIDES:
            (scratch / f'{side}.exe').write_bytes(bench.build('capa-api', side).data)
        self.service = ProjectService.create(scratch / 'older.exe', scratch / 'newer.exe', 'live rules', scratch / 'case')
        self.hashes = {a.side: a.sha256 for a in self.service.project.artifacts}
        analysed(self.service, capa_document(self.hashes), scratch)
        self.ids = {next(iter(m.older + m.newer)).name: m.id for m in self.service.project.matches}

    @property
    def root(self) -> Path:
        return self.service.root

    @property
    def project(self):
        return self.service.project

    def accept(self, *names: str) -> None:
        for name in names:
            self.service.review_match(self.ids[name], 'accepted')

    def edit(self, change) -> None:
        """Commit what `change` does to a copy of the project (states a release can leave and no method makes)."""
        candidate = self.service.project.model_copy(deep=True)
        change(candidate)
        self.service._commit(candidate)

    # --- stored tool evidence ---------------------------------------------------------------------------------------

    def evidence(self, engine: str, side: str, run_id: str, key: str, digest: str) -> ToolEvidenceSet:
        build = self.bench.build('capa-api', side)
        if engine == 'capa':
            return capa.parse(golden(f'capa/capa-api-{side}.json'),
                              capa.ParseContext(run_id, side, build.copy, key, digest, build.pe_map,
                                                DEFAULT_LIMITS['capa']))
        common = dict(run_id=run_id, engine=engine, side=side, artifact_sha256=self.hashes[side], cache_key=key,
                      config_digest=digest)
        if engine == 'diec':
            return ToolEvidenceSet(**common, environment=(EnvironmentEvidence(
                category='compiler', toolchain='Microsoft Visual C/C++', detector_rule='msvc', heuristic=False,
                certainty='signature', source_run_id=run_id, raw_type='compiler'),))
        strings = tuple(StringEvidence(
            value_hash=hashlib.sha256(text).hexdigest(), length=len(text), display_value=text.decode(),
            encoding='ASCII', type='static', confidence_class='verified-bytes', extraction_method='floss-static',
            source_location=EvidenceLink(tool_run_id=run_id, artifact_sha256=self.hashes[side],
                                         file_offset=build.data.index(text)), source_run_id=run_id)
            for text in STRINGS if text in build.data)
        return ToolEvidenceSet(**common, image_base=rf.BASE, strings=strings)

    def store_tool(self, engine: str, side: str, *, change=None, options=None, run_id: str | None = None,
                   cached: bool = False) -> ToolRun:
        """One stored run and its evidence. `change` maps the evidence set to the one that is stored; `cached` stores a
        run that reused the evidence and the raw document of an earlier one."""
        manifest = ToolManifest(engine=engine, version=VERSIONS[engine], executable_sha256='e' * 64,
                                license='authored-test', rules_source='embedded', supported=True)
        options = options or {}
        key, digest = cache_key(self.hashes[side], manifest, options), config_digest(manifest, options)
        run_id = run_id or f'{engine}-{side}'
        evidence = self.evidence(engine, side, run_id, key, digest)
        evidence = change(evidence) if change else evidence
        raw = golden(f'capa/capa-api-{side}.json') if engine == 'capa' else b'{"authored":true}'
        store = ToolStore(EnrichmentStore(self.service.store), self.root, self.project.id, self.project.revision)
        run = ToolRun(run_id=run_id, engine=engine, side=side, input_artifact_hash=self.hashes[side],
                      config_digest=digest, cache_key=key, started_at='2026-12-24T00:00:00+00:00', elapsed=1,
                      status='ok' if evidence.evidence_count() else 'none-found',
                      evidence_count=evidence.evidence_count(), cache_hit=cached, profile=PROFILES[engine],
                      options=options, manifest=manifest,
                      stdout_digest=None if cached else hashlib.sha256(raw).hexdigest(),
                      raw_sidecar=None if cached else write_raw(self.root, engine, raw))
        store.publish_run(run)
        if not cached:
            store.publish_evidence(evidence)
        return run

    def store_tools(self, *, without=(), **changes) -> None:
        """All six runs except `without` ((engine, side) pairs); `changes['floss_older']` changes one evidence set."""
        for engine in ENGINES:
            for side in rf.SIDES:
                if (engine, side) not in without:
                    self.store_tool(engine, side, change=changes.get(f'{engine}_{side}'))

    # --- interpretation ---------------------------------------------------------------------------------------------

    def finding(self, name: str, ident: str, *, cwe='CWE-787', review='accepted') -> None:
        context = build_context(self.project, [self.ids[name]])
        found = Finding(id=ident, context_id=context.id, match_ids=[self.ids[name]], summary='A call was changed',
                        fix_purpose='unknown', category='unknown', cwe=cwe, cwe_rationale='authored', review=review,
                        hypothesis=Hypothesis(explanation='authored', supporting=[context.evidence[0].id]))
        self.service.add_interpretation(InterpretationRun(context=context, provider='test', model='test',
                                                          status='completed', findings=[found]))
