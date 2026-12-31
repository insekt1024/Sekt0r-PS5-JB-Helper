"""Lane A/C: ps5_jb_helper.download - offline, mocked unit tests.

Covers the download module used by both the WebKit autoloader flow and the
ElNino PS5 14.xx flow, including SHA-256 verification, retries, asset
resolution, and check_for_updates (which includes the elnino repo). No
network is used.
"""
import hashlib
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from ps5_jb_helper.download import (
    DownloadError,
    check_for_updates,
    find_asset,
    verify_sha256,
    download_file,
)
import ps5_jb_helper.download as dl


class _Resp:
    """Fake urllib response: context manager with .headers and .read(n)."""

    def __init__(self, body=b"", fail=False):
        self.body = body
        self.headers = {"Content-Length": str(len(body))}
        self._off = 0
        self.fail = fail

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        if self.fail:
            raise OSError("network down")
        if self._off >= len(self.body):
            return b""
        chunk = self.body[self._off:] if n < 0 else self.body[self._off:self._off + n]
        self._off += len(chunk)
        return chunk


# --------------------------------------------------------------------------- #
# download_file
# --------------------------------------------------------------------------- #
def test_download_file_ok_verifies_sha256(tmp_path, monkeypatch):
    dest = tmp_path / "bin" / "payload.elf"
    body = b"elf-payload-bytes"
    calls = []

    def fake_get(url, timeout=30):
        calls.append(url)
        return _Resp(body)

    monkeypatch.setattr(dl, "http_get", fake_get)
    sha = download_file(
        "https://example.com/payload.elf", dest,
        sha256=hashlib.sha256(body).hexdigest(),
    )
    assert dest.read_bytes() == body
    assert sha == hashlib.sha256(body).hexdigest()
    assert calls == ["https://example.com/payload.elf"]


def test_download_file_sha256_mismatch_raises(tmp_path, monkeypatch):
    dest = tmp_path / "payload.elf"

    def fake_get(url, timeout=30):
        return _Resp(b"wrong-bytes")

    monkeypatch.setattr(dl, "http_get", fake_get)
    with pytest.raises(DownloadError, match="SHA-256 mismatch"):
        download_file("https://example.com/payload.elf", dest, sha256="deadbeef")
    assert not dest.exists()


def test_download_file_retries_then_raises(tmp_path, monkeypatch):
    dest = tmp_path / "payload.elf"

    def fake_get(url, timeout=30):
        raise OSError("network down")

    monkeypatch.setattr(dl, "http_get", fake_get)
    with pytest.raises(DownloadError, match="Download failed after"):
        download_file("https://example.com/payload.elf", dest, max_retries=2, retry_delay=0)


# --------------------------------------------------------------------------- #
# find_asset / verify_sha256
# --------------------------------------------------------------------------- #
def test_find_asset():
    release = {
        "assets": [
            {"name": "host.py", "browser_download_url": "https://x/host.py"},
            {"name": "readme.txt", "browser_download_url": "https://x/readme.txt"},
        ]
    }
    asset = find_asset(release, "host", ".py")
    assert asset is not None and asset["name"] == "host.py"
    assert find_asset(release, "nomatch", ".py") is None


def test_verify_sha256(tmp_path):
    p = tmp_path / "f.txt"
    p.write_bytes(b"data")
    h = hashlib.sha256(b"data").hexdigest()
    assert verify_sha256(p, h) is True
    assert verify_sha256(p, "bad") is False


# --------------------------------------------------------------------------- #
# check_for_updates (includes elnino repo, non-fatal)
# --------------------------------------------------------------------------- #
def test_check_for_updates_elnino(monkeypatch):
    def fake_release(repo, tag=None):
        tags = {
            "itsPLK/ps5-webkit-autoloader": "v0.9.0",
            "BreadJS/elnino": "main",
        }
        return {"tag_name": tags.get(repo, "1.0.0")}

    monkeypatch.setattr(dl, "resolve_latest_release", fake_release)
    cfg = {
        "upstream": {
            "exploit_repo": "itsPLK/ps5-webkit-autoloader",
            "exploit_ref": "v0.8.0",
            "elnino_repo": "BreadJS/elnino",
            "elnino_ref": "v1.0.0",
        },
        "console": {},
    }
    res = check_for_updates(cfg)
    assert res["elnino"]["pinned"] == "v1.0.0"
    assert res["elnino"]["latest"] == "main"
    assert res["elnino"]["update_available"] is True
    assert "error" not in res["elnino"]
