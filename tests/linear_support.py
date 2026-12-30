"""Linear time on hostile text, measured so that a slow or busy machine does not fail it."""
from __future__ import annotations

import time
from collections.abc import Callable


def assert_linear(run: Callable[[str], object], make: Callable[[int], str], size: int, limit: float, name) -> None:
    """`run(make(size))` stays below `limit` seconds of processor time. A slow machine may take up to four times the
    limit, but only while a quarter of the text takes more than an eighth of the time: it takes a quarter when the
    work is linear and a sixteenth when it is quadratic."""
    def cost(length: int) -> float:
        text = make(length)
        began = time.process_time()
        run(text)
        return time.process_time() - began

    took = cost(size)
    if took >= limit:
        quarter = cost(size // 4)
        assert took < 4 * limit and took < 8 * quarter, (name, took, quarter)
