"""Carry the labels and normalized outputs of Tier R shards to the merge, and build the feature rows there (LBL-31).

A shard file is aggregate-only, so training needs these files beside it. The contract is SPEC-32 s13 "Label and output
transfer": exactly the files that the shard's finalized reports reference, with matching digests, or a visible failure.
Outputs stay a managed `output_store` run, so `train.load_outputs` reads a transferred set as credited evidence.
Adapted from PR #78, which copied loose files that lost their run marker and credit manifest.
"""
from __future__ import annotations

import shutil
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..common import canonical_json, strict_json
from . import contracts as C
from . import output_store as OS
from . import report_schemas as RS

MAX_SET_BYTES = 256 * 1024 * 1024         # one shard's labels, outputs and managed files, uncompressed
MAX_FEATURE_BYTES = 256 * 1024 * 1024     # canonical JSON of all merged feature rows

# `shard.refuse_microsoft`, passed in: `python -m ...shard` runs as `__main__`, so importing it here would raise the
# refusal of a second module copy that the running command does not catch.
Refuse = Callable[..., None]


class ArtifactError(ValueError):
    """The transferred set is not exactly what the shard's reports reference."""


@dataclass(frozen=True)
class Pair:
    labels: C.KnownAnswerLabels
    label_bytes: bytes
    outputs: dict[str, tuple[bytes, RS.EngineOutputDoc, str]]            # engine -> bytes, document, SHA-256


def _strings(value) -> set[str]:
    found: set[str] = set()
    todo = [value]
    while todo:
        item = todo.pop()
        if isinstance(item, str):
            found.add(item)
        elif isinstance(item, dict):
            todo += [*item, *item.values()]
        elif isinstance(item, list):
            todo += item
    return found


def _references(reports: Iterable[dict]) -> tuple[dict[str, str], dict[tuple[str, str], str]]:
    """({pair: labels digest}, {(pair, engine): output digest}) of finalized reports."""
    labels: dict[str, str] = {}
    outputs: dict[tuple[str, str], str] = {}
    for raw in reports:
        report = C.load_report(canonical_json(raw))
        for ref in report.inputs:
            if labels.setdefault(ref.pair_id, ref.labels_digest) != ref.labels_digest:
                raise ArtifactError(f'{ref.pair_id}: the reports scored different labels')
        for pair in report.pairs:
            if pair.status == 'ok':
                outputs[pair.pair_id, pair.engine] = pair.output_sha256
    return labels, outputs


def _load(labels_dir: Path, runs: Sequence[tuple[Path, Sequence[dict]]], refuse: Refuse) -> list[Pair]:
    """Every referenced label and output, each checked against the report digest that names it."""
    labels, _ = _references(report for _, reports in runs for report in reports)
    answers: dict[str, dict[str, tuple]] = {}
    for folder, reports in runs:
        records = OS.read_credited_outputs(folder)
        if records is None:
            raise ArtifactError(f'{folder.name}: not a managed output run')
        credit = strict_json(OS.read_output_bytes(folder / OS.CREDIT_FILE, RS.MAX_CREDIT_BYTES))
        # The reader proves that the outputs match the manifest's own reports; these must also be the shard's reports.
        if sorted(r['report_sha256'] for r in credit['reports']) != sorted(r['report_sha256'] for r in reports):
            raise ArtifactError(f'{folder.name}: the outputs are credited to other reports')
        refuse(*_strings(credit))
        for path, raw, doc, sha in records:
            refuse(*_strings(strict_json(raw)))
            answers.setdefault(path.name.removesuffix(f'.{doc.engine}.json'), {})[doc.engine] = raw, doc, sha
    pairs = []
    for pair_id, digest in sorted(labels.items()):
        path = labels_dir / f'{pair_id}.json'
        try:
            raw = OS.read_output_bytes(path, C.MAX_LABEL_BYTES)
        except OS.OutputError as exc:
            raise ArtifactError(f'labels {path.name}: {exc}') from None
        doc = C.load_labels(raw)
        if (doc.pair_id, doc.digest_sha256) != (pair_id, digest):
            raise ArtifactError(f'labels {path.name}: not the document that the report scored')
        plain = strict_json(raw)
        if C.dump_json(plain) != raw:       # the digest covers the content only, so check the written form as well
            raise ArtifactError(f'labels {path.name}: bytes differ from the written form')
        refuse(*_strings(plain))
        outputs = answers.get(pair_id, {})
        for engine, (_, output, _) in outputs.items():
            if (output.older_sha256, output.newer_sha256) != (doc.older.sha256, doc.newer.sha256):
                raise ArtifactError(f'{pair_id}: the {engine} output belongs to other images')
            if output.symbols != 'hidden':      # its debug images can be the engine images, so the hashes do not show it
                raise ArtifactError(f'{pair_id}: the {engine} output was made with visible symbols')
        pairs.append(Pair(doc, raw, outputs))
    return pairs


def _entries(root: Path) -> dict[str, int]:
    """{relative name: size} of everything below `root`; folders end with `/`. Links and devices are refused."""
    found: dict[str, int] = {}
    todo = [root]
    while todo:
        folder = todo.pop()
        for path in (folder, *folder.iterdir()):
            if path.is_symlink() or path.is_junction():
                raise ArtifactError(f'{path.name}: links are refused in a transferred set')
        for path in folder.iterdir():
            name = path.relative_to(root).as_posix()
            if path.is_dir():
                found[f'{name}/'] = 0
                todo.append(path)
            else:
                found[name] = path.stat().st_size
    return found


def _require_same(where: str, expected: Iterable[str], actual: Iterable[str]) -> None:
    expected, actual = set(expected), set(actual)
    missing, extra = sorted(expected - actual), sorted(actual - expected)
    if missing or extra:
        raise ArtifactError(f'{where}: {len(missing)} missing {missing[:5]}, {len(extra)} unexpected {extra[:5]}')


def _require_size(where: str, size: int, limit: int) -> None:
    if size > limit:
        raise ArtifactError(f'{where}: {size} bytes exceed the bound of {limit} bytes')


def read_set(root: Path, reports: Sequence[dict], refuse: Refuse) -> list[Pair]:
    """The verified pairs of one transferred shard set; anything missing, extra, linked or altered raises."""
    labels, outputs = _references(reports)
    entries = _entries(root)
    _require_same(root.name, ['labels/', 'outputs/', *(f'labels/{p}.json' for p in labels),
                              *(f'outputs/{OS.output_file_name(*key)}' for key in outputs),
                              *(f'outputs/{name}' for name in OS.MANAGED_FILES)], entries)
    _require_size(root.name, sum(entries.values()), MAX_SET_BYTES)
    return _load(root / 'labels', [(root / 'outputs', reports)], refuse)


def export_shard(evaluated: Mapping[str, Sequence[dict]], store: Path, dest: Path, refuse: Refuse) -> None:
    """Write the new directory `dest` from a shard's scratch `store`. `evaluated` maps an engine to its finalized reports;
    that engine's managed run is `store/outputs/<engine>`, and an engine without a readable report fails because a run is always
    credited to one. On any failure `dest` does not remain."""
    pairs = _load(store / 'labels', [(store / 'outputs' / e, r) for e, r in evaluated.items()], refuse)
    _require_size(dest.name, sum(len(p.label_bytes) + sum(len(o[0]) for o in p.outputs.values()) for p in pairs),
                  MAX_SET_BYTES)
    reports = [report for group in evaluated.values() for report in group]
    dest.mkdir(parents=True)                # an existing folder is never adopted, and so never removed below
    try:
        (dest / 'labels').mkdir()
        target = OS.OutputStore(dest / 'outputs')
        for pair in pairs:
            OS.publish_bytes(dest / 'labels' / f'{pair.labels.pair_id}.json', pair.label_bytes)
            for engine, (raw, _, _) in pair.outputs.items():
                target.write_raw(pair.labels.pair_id, engine, raw)
        target.finalize(reports)
        read_set(dest, reports, refuse)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise


def feature_rows(shards: Sequence[dict], root: Path, refuse: Refuse) -> list[dict]:
    """One `tier-r-feature-rows/1` document for each labelled pair of the merged shards, from `root/shard-<i>` sets.

    The pair id owns an output here. `train.load_outputs` keys by image hashes, which two cards over the same commits share.
    """
    from .. import train as T  # the pipeline is only needed when rows are built

    referenced = {f'shard-{doc["shard"]}': doc['reports'] for doc in shards if doc['reports']}
    _require_same('transferred shard sets', referenced, [p.name for p in root.iterdir()] if root.is_dir() else [])
    engines = {engine for reports in referenced.values() for _, engine in _references(reports)[1]}
    usable = bool(engines & set(T.FEATURE_ENGINES))
    documents, size = [], 0
    for name, reports in referenced.items():
        for pair in read_set(root / name, reports, refuse):
            if not usable:
                continue
            outputs = {e: (RS.engine_output_from_doc(doc), sha) for e, (_, doc, sha) in pair.outputs.items()}
            try:
                rows = T.build_pair_rows(pair.labels, outputs, T.profile_for(sorted(engines)))
            except T.TrainError as exc:
                raise ArtifactError(str(exc)) from None
            documents.append(rows.model_dump(mode='json'))
            size += len(canonical_json(documents[-1]))
            _require_size('merged feature rows', size, MAX_FEATURE_BYTES)
    return documents
