"""Which functions of the `.pdata` are parts of one (SPEC-31 03 s12.10, "Parts of a function"). Pure.

GCC puts the cold code of a function `f` in another place, `f.cold`, with an entry of its own in the `.pdata`, and
the extractor makes a function of it. The two share their labels: one part can load an address to which the
other one jumps. Nothing in the file names the pair. What tells is a direct jump from one into the other, and
the frame: cold code runs in that of its function, so its unwind data describe the same one, but no prologue."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable

from .labels import CODE, FOREIGN, OWN, PART
from .operands import stack_frame


class Parts:
    """A function is named by its entry in the `.pdata`, None when it has none. `described`: the image has a `.pdata`.
    `link` and `reach` have to see all functions before `related` is asked."""

    def __init__(self, function_at: Callable[[int], int | None], eh_for: Callable[[int], str | None],
                 described: bool = False):
        self.function_at, self.eh_for, self.described = function_at, eh_for, described
        self.links: dict[int, set[int]] = {}
        self.split: set[int] = set()  # the functions with a direct jump from or to one without prologue
        self.reached: dict[int, set[int | None] | None] = {}
        self.frames: dict[int, tuple[int, int, frozenset[int]] | None] = {}
        self.handlers: dict[int, bool] = {}

    def frame(self, home: int) -> tuple[int, int, frozenset[int]] | None:
        if home not in self.frames:
            self.frames[home] = stack_frame(self.eh_for(home))
        return self.frames[home]

    def bare(self, home: int) -> bool:
        """Whether the code is known to have no prologue."""
        return (self.frame(home) or (1,))[0] == 0

    def headless(self, home: int) -> bool:
        """Whether the code begins in a frame that it does not make. No function does, so this is a cold part."""
        return self.bare(home) and any(self.frame(home))

    def link(self, site: int, target: int) -> None:
        """A direct jump. One to the beginning of a function can be a tail call."""
        one, other = self.function_at(site), self.function_at(target)
        if one is None or other is None or one == other or target == other and not self.headless(other):
            return
        for home, part in ((one, other), (other, one)):
            self.links.setdefault(home, set()).add(part)
            if self.bare(part):
                self.split.add(home)

    def reach(self, home: int | None, rvas: Iterable[int] | None) -> None:
        """All places outside to which the computed jumps of a function can lead, None when these are not known."""
        if home is None:
            return
        if rvas is None:
            self.reached[home] = None
        elif (known := self.reached.setdefault(home, set())) is not None:
            known.update(map(self.function_at, rvas))

    def alike(self, one: int | None, other: int | None) -> bool:
        """Whether the unwind data allow that both are parts of one function. Those that cannot be read exclude
        nothing, and neither does it when both have none."""
        if one == other or one is None or other is None:
            return one == other
        a, b = self.frame(one), self.frame(other)
        return a is None or b is None or 0 in (a[0], b[0]) and a[1:] == b[1:]

    def related(self, one: int | None, other: int | None) -> bool | None:
        """Whether both are parts of one function, None when nothing tells."""
        if one == other:
            return None if one is None else True
        if one is None or other is None:
            return False
        if other in self.links.get(one, ()):
            return True
        return None if self.alike(one, other) and (self.open(one, other) or self.open(other, one)) else False

    def open(self, home: int, cold: int) -> bool:
        """Whether `cold` can be the cold part of a function without a direct jump between them. Such a part has no
        jump to another function, the function has no other one, and a computed jump or an exception leads there."""
        if self.frame(cold) is not None and not self.bare(cold):
            return False
        if self.bare(cold) and cold in self.links or home in self.split:
            return False
        known = self.reached.get(home)
        return known is None or cold in known or self.frame(home) is None or self.handles(home)

    def handles(self, home: int) -> bool:
        """Whether an exception can lead from the function to another place."""
        if home not in self.handlers:
            self.handlers[home] = json.loads(self.eh_for(home) or '{}').get('handler') is not None
        return self.handlers[home]

    def kind(self, home: int | None, rva: int, final: bool = True) -> str | None:
        """What an address of code is for the function at `home`, as in `labels`. None: it has no `.pdata`. `final`:
        what is known of all functions counts, not the unwind data alone."""
        other = self.function_at(rva)
        if other is None:
            return None
        if rva == other and not self.headless(other):
            return CODE
        if home == other:
            return OWN
        same = self.related(home, other) if final else None if self.alike(home, other) else False
        return {True: OWN, None: PART, False: FOREIGN}[same]
