"""The save builds every record of the project anew: the cyclic garbage collector waits for it, and only for that."""
from __future__ import annotations

import gc

import pytest

from patchtrace import persistence
from patchtrace.service import ProjectService


@pytest.fixture(params=[True, False], ids=['on', 'off'])
def collector(request):
    """The collector as the caller left it."""
    before = gc.isenabled()
    (gc.enable if request.param else gc.disable)()
    yield request.param
    (gc.enable if before else gc.disable)()


@pytest.mark.parametrize('failure', [None, ValueError, KeyboardInterrupt])
def test_a_save_pauses_the_collector_and_leaves_it_as_it_was(tmp_path, monkeypatch, collector, failure):
    seen = []
    with ProjectService.sample(tmp_path / 'case') as service:
        original = persistence.validate_project

        def observed(project):
            seen.append(gc.isenabled())
            if failure is not None:
                raise failure('authored')
            return original(project)
        with monkeypatch.context() as patch:
            patch.setattr(persistence, 'validate_project', observed)
            if failure is None:
                service.store.save(service.project)
            else:
                with pytest.raises(failure):
                    service.store.save(service.project)
        assert seen == [False] and gc.isenabled() is collector
