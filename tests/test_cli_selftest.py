"""CLI entry: `python ps5_jb_helper_main.py --self-test` must run headlessly."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ps5_jb_helper_main as M  # noqa: E402


def test_self_test_flag_runs_headless_cli(monkeypatch):
    calls = []

    def fake_cli():
        calls.append(1)
        return 0

    monkeypatch.setattr(M, "_cli_self_test", fake_cli)
    with pytest.raises(SystemExit) as ei:
        M.main(["--self-test"])
    assert ei.value.code == 0
    assert calls == [1]