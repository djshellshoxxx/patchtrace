"""Reading the stored ranking again after an edit costs what the edit changed, and answers what a fresh read
answers (SPEC-07 section 10, "Between two edits"). Synthetic data."""
from __future__ import annotations

import json
import random

import pytest

from patchtrace.enrichment import identity, pipeline, views
from patchtrace.enrichment.contracts import EnrichmentError, RankingConfig
from patchtrace.enrichment.ranking import config_digest
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.models import AnalysisRun, FunctionMatch, FunctionRecord
from patchtrace.persistence import ProjectStore
from patchtrace.service import ProjectService

PAIRS = 60
NAMES = ['FUN_1', 'caf\u00e9', 'cafe\u0301', 'na\u00efve\n', 'x' * 90]
CODE = [None, '', 'int f(void) {\n  return 0;\n}',
        'int f(int n) {\r\n  if (n > 4) return 1;\n  memcpy(a, b, n);\n}',
        'caf\u00e9();\u2028ok();']


def grow(service: ProjectService, pairs: int = PAIRS) -> None:
    """Replace the matches of the sample by many small pairs of its run."""
    project = service.project
    run = next(r for r in project.runs if r.status == 'completed' and r.raw_sha256)
    sides = {a.side: a.id for a in project.artifacts}

    def function(side: str, number: int) -> FunctionRecord:
        return FunctionRecord(artifact_id=sides[side], run_id=run.id,
                              name=NAMES[number % len(NAMES)] + str(number),
                              address=None if number % 11 == 3 else f'{0x140001000 + number * 64:x}',
                              code=CODE[(number + (side == 'newer')) % len(CODE)])
    matches = [FunctionMatch(run_id=run.id, category='modified', quality='q',
                             older=[function('older', n)], newer=[function('newer', n)])
               for n in range(pairs)]
    service._commit(project.model_copy(update={'matches': matches, 'interpretations': [], 'annotations': []}))


@pytest.fixture
def service(tmp_path):
    with ProjectService.sample(tmp_path / 'case') as opened:
        grow(opened)
        yield opened


def rank(service: ProjectService) -> EnrichmentStore:
    store = EnrichmentStore(service.store)
    pipeline.publish(store, service.project, pipeline.run(service.project))
    return store


def correct(service: ProjectService, first, second) -> None:
    service.correct_match(first.id, [f.id for f in first.older], [f.id for f in second.newer], 'modified',
                          'authored')


def undo(service: ProjectService) -> None:
    service.restore_match_override(next(a.id for a in reversed(service.project.annotations)
                                        if a.kind == 'match-override' and not a.stale))


def edit(service: ProjectService, rnd: random.Random) -> str:
    matches = service.project.matches
    active = [a for a in service.project.annotations if a.kind == 'match-override' and not a.stale]
    kind = rnd.choice(['review', 'note', 'correct', 'correct', 'swap', 'undo', 'undo', 'run', 'touch'])
    if kind == 'review':
        service.review_match(rnd.choice(matches).id, rnd.choice(['accepted', 'rejected', 'unreviewed']))
    elif kind == 'note':
        service.annotate(rnd.choice(matches).id, 'text')
    elif kind == 'correct':
        first = rnd.choice([m for m in matches if m.older])
        correct(service, first, rnd.choice([m for m in matches if m.newer]))
    elif kind == 'undo' and active:
        undo(service)
    elif kind == 'swap':
        service.swap_orientation()
    elif kind == 'run':  # another completed run without matches, or the one that has them comes last again
        runs = list(service.project.runs)
        runs = [*runs[1:], runs[0]] if len(runs) > 1 else [*runs, AnalysisRun(
            status='completed', raw_path=runs[0].raw_path, raw_sha256=runs[0].raw_sha256)]
        service._commit(service.project.model_copy(update={'runs': runs}))
    elif kind == 'touch':  # what an edit never does today, but a reader must notice
        index = rnd.randrange(len(matches))
        match = matches[index]
        side = 'older' if match.older else 'newer'
        function = getattr(match, side)[0]
        field = rnd.choice(['code', 'name', 'address', 'quality', 'id'])
        value = {'code': rnd.choice(CODE), 'name': rnd.choice(NAMES),
                 'address': rnd.choice([None, '10', 'zz'])}
        if field in value:
            changed = match.model_copy(update={side: [function.model_copy(update={field: value[field]}),
                                                      *getattr(match, side)[1:]]})
        else:
            changed = match.model_copy(update={field: f'other-{rnd.random()}'})
        service._commit(service.project.model_copy(update={
            'matches': [*matches[:index], changed, *matches[index + 1:]]}))
    return kind


def fresh(service: ProjectService, load):
    """What a reader that never read this project before answers."""
    reader = EnrichmentStore(service.store)
    kept, service.store.kept = service.store.kept, {}
    try:
        return load(reader, service.project)
    finally:
        service.store.kept = kept


def by_profile(store, project):
    return pipeline.load_profile(store, project, config_digest(RankingConfig()))


def test_input_digest_is_the_identity_of_the_whole_payload(service):
    """Stored rows carry this digest: another way to compute it must give the same bytes."""
    view = views.build_views(service.project)
    pairings = [{'pairing_id': m.pairing_id, 'match_id': m.match_id, 'quality': m.quality,
                 'code': [None if f.code is None else identity.excerpt_sha256(f.code)
                          for f in m.older + m.newer]}
                for m in view.matches]
    pairings.sort(key=lambda item: (item['pairing_id'], item['match_id']))
    expected = identity.domain_id('enrichment-input', 1, {'diff_id': view.diff_id, 'pairings': pairings})
    assert pipeline.input_digest(view) == expected == pipeline.guard_for(service.project).input_digest


@pytest.mark.parametrize('load', [pipeline.load_default, by_profile], ids=['default', 'profile'])
def test_only_what_an_edit_changed_is_read_again(service, monkeypatch, load):
    store = rank(service)
    ranking, sets, note = load(store, service.project)
    assert ranking is not None and len(sets) == PAIRS and note == ''
    read = []
    real = views.match_view
    monkeypatch.setattr(views, 'match_view', lambda match, *rest: read.append(match.id) or real(match, *rest))
    first, second = service.project.matches[4], service.project.matches[9]
    service.review_match(first.id, 'accepted')
    assert load(store, service.project)[0] is not None
    assert not read  # a review changes no input of the ranking
    correct(service, first, second)
    assert load(store, service.project)[0] is None
    changed = {m.id for m in service.project.matches[-1:]} | {
        m.id for m in service.project.matches if m.category == 'unmatched'}
    assert len(changed) == 3 and set(read) == changed
    read.clear()
    undo(service)
    again = load(store, service.project)
    assert again[0] is ranking and again[1] is sets, 'the stored ranking was parsed again'
    assert set(read) == {first.id, second.id}


@pytest.mark.parametrize('seed', range(6))
def test_reading_after_random_edits_equals_a_first_read(service, seed):
    rnd = random.Random(seed)
    store = rank(service)
    outcomes = set()
    for step in range(25):
        kind = edit(service, rnd)
        if step == 12 and pipeline.load_default(store, service.project)[0] is None:
            rank(service)
        for load in (pipeline.load_default, by_profile):
            got = load(store, service.project)
            assert got == fresh(service, load), (step, kind)
            outcomes.add(got[0] is not None)
        entry = store.entries('pipeline', pipeline.guard_for(service.project))
        assert any(not e.stale for e in entry) == (got[0] is not None)
    assert outcomes == {True, False}


def test_a_replaced_or_damaged_row_is_not_answered_from_memory(service):
    store = rank(service)
    ranking, sets, _note = pipeline.load_default(store, service.project)
    db = service.store.connection
    row_id, body = db.execute("SELECT id, body FROM enrichment_entries WHERE kind='signals'").fetchone()
    with db:
        db.execute('UPDATE enrichment_entries SET body=? WHERE id=?',
                   (body.replace('complete', 'partial'), row_id))
    with pytest.raises(EnrichmentError, match='integrity'):
        pipeline.load_default(store, service.project)
    items = json.loads(body)
    items['items'] = items['items'][:-1]
    text = json.dumps(items, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    import hashlib
    with db:
        db.execute('UPDATE enrichment_entries SET body=?, body_sha256=? WHERE id=?',
                   (text, hashlib.sha256(text.encode()).hexdigest(), row_id))
    assert pipeline.load_default(store, service.project)[1] == sets[:-1]


def test_a_function_of_another_run_is_refused_every_time(service):
    store = rank(service)
    pipeline.load_default(store, service.project)
    match = service.project.matches[0]
    foreign = match.model_copy(update={'older': [match.older[0].model_copy(update={'run_id': 'other'})]})
    project = service.project.model_copy(update={'matches': [foreign, *service.project.matches[1:]]})
    for _ in range(2):
        assert pipeline.load_default(store, project)[2] == 'Ranking unavailable: no completed analysis run.'


def test_two_open_projects_do_not_share_what_is_kept(service, tmp_path):
    with ProjectService.sample(tmp_path / 'second') as other:
        assert isinstance(other.store, ProjectStore) and other.store.kept is not service.store.kept
