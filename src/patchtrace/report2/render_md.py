"""Markdown renderer (SPEC-50 7.4): data reaches the page only through the escaping matrix or a computed fence."""
from __future__ import annotations

from . import text
from .blocks import NO_APPENDIX, Block, appendix_blocks, build_blocks
from .render_json import render_json


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    if not rows:
        return []
    return ['| ' + ' | '.join(headers) + ' |', '|' + '---|' * len(headers),
            *('| ' + ' | '.join(text.md_cell(c) for c in row) + ' |' for row in rows)]


def _block(block: Block) -> list[str]:
    kind, *args = block
    if kind in ('h1', 'h2'):
        return ['#' * int(kind[1]) + ' ' + args[0]]
    if kind == 'h3':
        return ['### ' + text.md_heading(args[0])]
    if kind == 'note':
        return [args[0]]
    if kind == 'para':
        return [text.md_paragraph(args[0])]
    if kind == 'facts':
        return ['\n'.join(f'- {label}: {text.md_paragraph(value)}' for label, value in args[0])]
    if kind == 'bullets':
        return ['\n'.join('- ' + text.md_paragraph(v) for v in args[0])] if args[0] else []
    if kind == 'table':
        table = _table(*args)
        return ['\n'.join(table)] if table else []
    return [text.md_fence(args[0])]


def _chunks(blocks: list[Block]) -> str:
    return '\n\n'.join(chunk for block in blocks for chunk in _block(block)) + '\n'


def render_md(data: dict, *, appendix: str | None = None, max_bytes: int | None = None) -> str:
    """`appendix` is the rendered JSON when the caller has it; with `max_bytes` it is left out if it does not fit."""
    body = _chunks(build_blocks(data))
    page = f'{body}\n{_chunks(appendix_blocks(appendix or render_json(data)))}'
    if max_bytes is not None and len(text.encode_report(page)) > max_bytes:
        page = f'{body}\n{_chunks(NO_APPENDIX)}'
    return page
