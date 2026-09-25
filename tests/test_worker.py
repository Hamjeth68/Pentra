from __future__ import annotations

from types import SimpleNamespace

import pytest

from worker.tasks import _targets_for


def test_targets_for_reads_persisted_params():
    assert _targets_for(SimpleNamespace(params={"targets": ["https://example.test"]})) == [
        "https://example.test"
    ]


def test_targets_for_rejects_empty_params():
    with pytest.raises(ValueError, match="no targets"):
        _targets_for(SimpleNamespace(params={}))
