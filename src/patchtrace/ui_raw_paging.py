"""Background fixed-offset raw pages; only exact current requests may publish bytes."""
from __future__ import annotations

from dataclasses import dataclass, replace

from .artifact_bytes import VerifiedArtifactReader
from .gui.qt.codediff import clear_selections, compose_selections, row_selection
from .gui.qt.theme import DARK
from .pe_overview import PeOverview
from .raw_view import RawSide, build_side, differing_lines
from .representations import DEFAULT_PAGE_SIZE, Representation


@dataclass(frozen=True, slots=True)
class SideInput:
    side: str
    reader: VerifiedArtifactReader | None
    overview: PeOverview | None
    address: str | None
    missing: str | None


@dataclass(frozen=True, slots=True)
class PageRequest:
    sides: tuple[SideInput, SideInput]
    choice: str
    representation: Representation
    page_index: int


@dataclass(frozen=True, slots=True)
class PageResult:
    sides: tuple[RawSide, RawSide]
    pages: int
    page_index: int
    differing: tuple[int, ...]
    clamped_from: int | None = None


def build_page(request: PageRequest, checkpoint) -> PageResult:
    """Read at most one bounded page per side, checking cancellation between reads."""
    def sides_at(index: int) -> tuple[RawSide, RawSide]:
        output = []
        for item in request.sides:
            if checkpoint():
                raise InterruptedError('raw page cancelled')
            if item.missing is not None:
                raw = RawSide(item.side, None, None, None, 0, item.missing)
            else:
                raw = build_side(item.side, item.reader, item.overview, item.address,
                                 request.choice, request.representation, index, DEFAULT_PAGE_SIZE)
            output.append(raw)
        return output[0], output[1]

    sides = sides_at(request.page_index)
    pages = max(1, *(side.pages for side in sides))
    clamped_from = None
    page_index = request.page_index
    if page_index >= pages:
        clamped_from = page_index + 1
        page_index = pages - 1
        sides = sides_at(page_index)
    if checkpoint():
        raise InterruptedError('raw page cancelled')
    return PageResult(sides, pages, page_index,
                      differing_lines(sides[0], sides[1], request.representation), clamped_from)


class RawPagingController:
    CHANNEL = 'lane:raw-fixed-paging'

    def __init__(self, window):
        self.window = window
        self.tasks = window.panels.tasks
        self.key = None
        self.result: PageResult | None = None
        self.pending = False
        self.closed = False
        self.lane = None
        self.token = None

    def _key(self):
        window = self.window
        match = window.current_match()
        return (window._project_inspection_key(), id(window._current_inspection()),
                window.project.revision if window.project else None, match.id if match else None,
                window.mode.currentIndex(), window.raw_scope.currentIndex(), window.raw_page.value(),
                window.raw_alignment.active())

    def invalidate(self):
        if self.token is not None:
            self.token.set()
            self.token = None
        self.tasks.cancel(self.CHANNEL)
        self.key = None
        self.result = None
        self.pending = False
        self.window._raw_sides = {}

    def shutdown(self):
        self.closed = True
        self.invalidate()

    def request(self, match, inspection):
        if self.closed or self.window.raw_alignment.active():
            self.invalidate()
            return
        key = self._key()
        if key == self.key:
            if self.result is not None:
                # The one-time clamp explanation disappears on an explicit redisplay.
                self.result = replace(self.result, clamped_from=None)
                self._display(self.result)
            elif self.pending:
                self._loading()
            else:
                self.key = None  # A failed page may be retried without changing the selection.
            if self.key is not None:
                return
        self.invalidate()
        self.key = key
        window = self.window
        choice = window.raw_scope.currentIndex()
        representation = window.RAW_MODES[window.mode.currentIndex()]
        inputs = []
        for side in ('older', 'newer'):
            functions = getattr(match, side)
            info = inspection.sides[side]
            reader = inspection.reader(side)
            missing = None
            if choice == 1 and not functions:
                missing = f'No {side} function in this relationship.'
            elif reader is None and info.error:
                missing = f'Verified artifact bytes unavailable ({info.error_code}): {info.error}'
            inputs.append(SideInput(side, reader, info.overview,
                                    functions[0].address if functions else None, missing))
        request = PageRequest((inputs[0], inputs[1]), ('whole', 'entry')[choice],
                              representation, window.raw_page.value() - 1)
        self.pending = True
        self._loading()
        if self.lane is None:
            self.lane = self.tasks.lane('raw-fixed-paging', lambda: None)
        self.token = self.lane.submit(
            lambda state, token, report: build_page(request, token.checkpoint),
            on_result=lambda result: self._ready(result, key),
            on_error=lambda error: self._failed(error, key), coalesce=True)

    def _current(self, key):
        return (not self.closed and self.key == key and self._key() == key
                and self.window._current_inspection() is not None)

    def _loading(self):
        window = self.window
        window._raw_sides = {}
        for view in window.views.values():
            clear_selections(view, 'diff')
            view.setPlainText('Reading verified original bytes for this page…')
        window.match_label.setText('Reading raw page…')
        window.match_label.setToolTip('No raw bytes displayed while the page is loading.')

    def _ready(self, result: PageResult, key):
        if not self._current(key):
            return
        self.pending = False
        window = self.window
        window.raw_page.blockSignals(True)
        window.raw_page.setMaximum(result.pages)
        window.raw_page.setValue(result.page_index + 1)
        window.raw_page.blockSignals(False)
        self.key = self._key()  # A clamped request now belongs to the displayed page.
        self.result = result
        self._display(result)

    def _failed(self, error, key):
        if not self._current(key):
            return
        self.pending = False
        self.window._raw_sides = {}
        for view in self.window.views.values():
            clear_selections(view, 'diff')
            view.setPlainText(f'[Raw page unavailable: {error.text}]')
        self.window.match_label.setText('Raw page unavailable; retry this page after inspection.')
        self.window.match_label.setToolTip('No raw bytes displayed.')

    def _display(self, result: PageResult):
        window = self.window
        sides = dict(zip(('older', 'newer'), result.sides, strict=True))
        window._raw_sides = sides
        for side, raw in sides.items():
            view = window.views[side]
            view.setPlainText(raw.rendered.text if raw.rendered else f'[{raw.message}]')
            selections = (row_selection(view, line, line, DARK.hunk_replace)
                          for line in result.differing if raw.rendered)
            compose_selections(view, 'diff', [item for item in selections if item])
        captions = [f'{side.upper()}: {raw.rendered.caption}' for side, raw in sides.items() if raw.rendered]
        representation = window.RAW_MODES[window.mode.currentIndex()]
        summary = (f'{representation.value.upper()} · original on-disk bytes · '
                   f'page {result.page_index + 1} of {result.pages}')
        if result.differing:
            summary += f' · {len(result.differing)} line(s) with differing bytes at equal offsets'
        for side in ('older', 'newer'):
            count = len(getattr(window.current_match(), side))
            if count > 1 and window.raw_scope.currentIndex() == 1:
                summary += f' · {side}: first of {count} functions used for entry scope'
        if result.clamped_from is not None:
            summary += (f' · requested page {result.clamped_from} is past the end; '
                        f'showing last page {result.pages}')
        window.match_label.setText(summary)
        window.match_label.setToolTip('\n\n'.join(captions) or 'No raw bytes displayed.')
