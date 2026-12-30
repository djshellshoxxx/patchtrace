"""What look-alikes call (SPEC-31 04 s5, `ladder/8`): two functions with equal masked bytes (`h1`) that differ only in
the import or the function that they call are two functions, and their call sites say which belongs to which.

`calls_fit_another(st, x, y)` refuses such a pair when both hold:

* a call site contradicts it: another import, or a callee that is already paired with something else;
* an open look-alike of x or of y on the other side fits without a contradiction.

Without that look-alike the pair stays: a wrapper whose import was really replaced is still the same function, and the
change facts show the replaced call. A site that nobody can resolve, and a pair of callees that are both open, say
nothing. Only pairs that existed before the current pass or wave began count, so no decision depends on the order
inside it, and swapping the two sides mirrors the result.
"""
from __future__ import annotations

from .state import State

_UNKNOWN = ('?',)
_OPEN = ('U',)
Tokens = tuple[tuple, ...]


class LookAlikes:
    """What the open look-alikes of both sides call, as of the start of the current pass or wave."""

    def __init__(self, st: State) -> None:
        self._st = st
        self._start = st.pass_start_seq
        self._tokens: dict[tuple[bool, int], Tokens] = {}
        self._called: dict[tuple[bool, int], set[Tokens]] = {}

    def _pair_before(self, older: bool, fid: int) -> int:
        """Index of the pair that held the function when the pass began, -1 when it was open."""
        st = self._st
        index = (st.pair_a if older else st.pair_b)[fid]
        return index if index >= 0 and st.pairs[index].seq < self._start else -1

    def _function(self, older: bool, fid: int) -> tuple:
        """The function by the older fid of its pair. An open one counts as paired when its masked body is the only
        one of its kind in both images: P05 pairs it, now or a little later."""
        st = self._st
        index = self._pair_before(older, fid)
        if index >= 0:
            return 'F', st.pairs[index].older_fid
        side = st.a if older else st.b
        body = side.h1[fid] if side.content_ok[fid] else None
        if body is not None:
            olds, news = st.a.with_body(body), st.b.with_body(body)
            if len(olds) == len(news) == 1 and self._pair_before(True, olds[0]) == self._pair_before(False, news[0]) == -1:
                return 'F', olds[0]
        return _OPEN

    def tokens(self, older: bool, fid: int) -> Tokens:
        """What each call site reaches, comparable between the two sides."""
        got = self._tokens.get((older, fid))
        if got is None:
            out: list[tuple] = []
            for callee, import_key, _jump in (self._st.a if older else self._st.b).sites[fid]:
                if import_key:
                    out.append(('I', import_key))
                elif callee < 0:
                    out.append(_UNKNOWN)
                elif callee == fid:
                    out.append(('S',))
                else:
                    out.append(self._function(older, callee))
            got = self._tokens[(older, fid)] = tuple(out)
        return got

    def _family(self, older: bool, h1: int) -> set[Tokens]:
        """What the open functions with this masked body call."""
        got = self._called.get((older, h1))
        if got is None:
            members = (self._st.a if older else self._st.b).with_body(h1)
            self._st.budget.tick(len(members))
            got = self._called[(older, h1)] = {self.tokens(older, fid) for fid in members
                                               if self._pair_before(older, fid) < 0}
        return got

    def _fits(self, older: bool, h1: int, called: Tokens) -> bool:
        """An open function of that side with this masked body has no call site that contradicts `called`."""
        family = self._family(older, h1)
        if called in family:
            return True
        self._st.budget.tick(len(family))
        return any(not contradict(called, other) for other in family)

    def tell_apart(self, x: int, y: int) -> bool:
        """An open look-alike on either side calls something else than x and y do."""
        h1, called = self._st.a.h1[x], self.tokens(True, x)
        if h1 is None or h1 != self._st.b.h1[y]:
            return False
        families = self._family(True, h1), self._family(False, h1)
        self._st.budget.tick(sum(map(len, families)))
        return any(contradict(called, other) for family in families for other in family)

    def refuse(self, x: int, y: int) -> bool:
        st = self._st
        h1 = st.a.h1[x]
        if h1 is None or h1 != st.b.h1[y]:
            return False
        older, newer = self.tokens(True, x), self.tokens(False, y)
        # `x` and `y` are open functions of these families themselves, but they contradict each other
        return contradict(older, newer) and (self._fits(False, h1, older) or self._fits(True, h1, newer))


def contradict(older: Tokens, newer: Tokens) -> bool:
    """Some call site reaches two things that are known to be different."""
    return len(older) == len(newer) and any(
        p != q and p != _UNKNOWN and q != _UNKNOWN for p, q in zip(older, newer, strict=True))


def _known(st: State) -> LookAlikes:
    known = st.pass_cache.get('look-alikes')
    if known is None:
        known = st.pass_cache['look-alikes'] = LookAlikes(st)
    return known


def calls_fit_another(st: State, x: int, y: int) -> bool:
    return _known(st).refuse(x, y)


def calls_tell_apart(st: State, x: int, y: int) -> bool:
    return _known(st).tell_apart(x, y)


__all__ = ['LookAlikes', 'calls_fit_another', 'calls_tell_apart', 'contradict']
