"""Extraction runs host.py in-process (onefile sys.executable is a locked
temp payload exe — WinError 2 on spawn). Verify real behavior: the extractor
sees the right argv, SystemExit(0) is success, nonzero is DownloadError,
and sys.argv is always restored.
"""
import sys
from pathlib import Path

import pytest

from ps5_jb_helper import orchestrator
from ps5_jb_helper.download import DownloadError


def _write_host(tmp_path, body):
    hp = tmp_path / "host.py"
    hp.write_text(body, encoding="utf-8")
    return hp


def test_extractor_receives_extract_argv(tmp_path):
    host = _write_host(
        tmp_path,
        "import sys, pathlib\n"
        "pathlib.Path(sys.argv[-1], 'marker.txt').write_text('ok')\n"
        "sys.exit(0)\n",
    )
    argv_before = list(sys.argv)
    orchestrator.extract_host_asset(host, tmp_path)
    assert (tmp_path / "marker.txt").read_text() == "ok"
    assert sys.argv == argv_before


def test_nonzero_exit_raises_downloaderror(tmp_path):
    host = _write_host(tmp_path, "import sys; sys.exit(3)\n")
    with pytest.raises(DownloadError, match="exit 3"):
        orchestrator.extract_host_asset(host, tmp_path)


def test_host_py_error_wrapped_and_argv_restored(tmp_path):
    host = _write_host(tmp_path, "raise ValueError('boom')\n")
    argv_before = list(sys.argv)
    with pytest.raises(DownloadError, match="boom"):
        orchestrator.extract_host_asset(host, tmp_path)
    assert sys.argv == argv_before