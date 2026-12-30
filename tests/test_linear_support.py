"""The linear-time check of the hostile text tests accepts slow linear work and refuses quadratic work."""
from __future__ import annotations

import linear_support
import pytest
from linear_support import assert_linear


def costs(monkeypatch, seconds):
    """A processor clock that advances by `seconds(length of the text)` with every run."""
    now = [0.0]
    monkeypatch.setattr(linear_support.time, 'process_time', lambda: now[0])
    return lambda text: now.__setitem__(0, now[0] + seconds(len(text)))


@pytest.mark.parametrize(('seconds', 'fine'), [
    (lambda n: n / 1000, True),  # 1 s, below the limit
    (lambda n: n / 100, True),  # 10 s and 2.5 s: linear on a slow machine
    (lambda n: n / 80, False),  # 12.5 s: too slow, although linear
    (lambda n: (n / 500) ** 2, False),  # 4 s and 0.25 s: quadratic
])
def test_only_linear_work_passes_above_the_limit(monkeypatch, seconds, fine):
    run = costs(monkeypatch, seconds)
    if fine:
        assert_linear(run, 'x'.__mul__, 1000, 3.0, 'case')
    else:
        with pytest.raises(AssertionError, match='case'):
            assert_linear(run, 'x'.__mul__, 1000, 3.0, 'case')


@pytest.mark.parametrize(('seconds', 'lengths'), [(0.1, [250]), (0.2, [250, 1000])])
def test_the_long_run_is_left_out_only_when_quadratic_work_would_pass_too(monkeypatch, seconds, lengths):
    ran = []
    run = costs(monkeypatch, lambda n: ran.append(n) or seconds)
    assert_linear(run, 'x'.__mul__, 1000, 3.0, 'case')
    assert ran == lengths
