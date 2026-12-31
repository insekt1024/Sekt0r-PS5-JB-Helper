"""Lane A/C: ps5_jb_helper.orchestrator - offline, mocked ElNino download flow.

Covers the ElNino (PS5 14.xx, incl. 14.42) host-asset download, extraction,
tree validation, autoload overlay, and the full download_all() flow, all
without network access. The WebKit autoloader path is exercised by the
existing tests/test_orchestrator_webkit.py and is left untouched.
"""
import hashlib
import io
import zipfile
from pathlib import Path

import pytest

from ps5_jb_helper.config import DEFAULT_CONFIG
from ps5_jb_helper.download import DownloadError
from ps5_jb_helper import orchestrator
from ps5_jb_helper.orchestrator import (
    download_host_asset,
    download_all,
    _resolve_latest_elnino,
    apply_autoload_overlay,
    _pick_autoload,
    validate_staged_tree,
    extract_host_asset,
)


def cfg(**upstream_overrides):
    """Config clone with auto_update disabled (pinned path, no network)."""
    c = dict(DEFAULT_CONFIG)
    c["upstream"] = dict(DEFAULT_CONFIG["upstream"])
    c["upstream"].update(upstream_overrides)
    c["auto_update"] = {"enabled": False}
    return c


# --------------------------------------------------------------------------- #
# _resolve_latest_elnino
# --------------------------------------------------------------------------- #
def test_resolve_latest_elnino_disabled_returns_none():
    c = cfg(elnino_repo="BreadJS/elnino", elnino_ref="main")
    assert _resolve_latest_elnino(c) is None


def test_resolve_latest_elnino_enabled_builds_zipball_url():
    c = cfg(elnino_repo="BreadJS/elnino", elnino_ref="main")
    c["auto_update"] = {"enabled": True}
    info = _resolve_latest_elnino(c)
    assert info is not None
    assert "BreadJS/elnino" in info["url"]
    assert info["url"].endswith("zipball/main")
    assert info["sha256"] == ""
    assert info["tag"] == "main"


# --------------------------------------------------------------------------- #
# download_host_asset (elnino)
# --------------------------------------------------------------------------- #
def test_download_host_asset_elnino_uses_pinned_url(tmp_path, monkeypatch):
    c = cfg(
        elnino_asset_url="https://codeload.github.com/BreadJS/elnino/zip/refs/heads/main",
        elnino_asset_sha256="",
        elnino_ref="main",
    )
    captured = {}

    def fake_download_file(url, dest, sha256=None, progress=None):
        captured["url"] = url
        captured["sha"] = sha256
        Path(dest).write_bytes(b"host payload")
        return hashlib.sha256(b"host payload").hexdigest()

    monkeypatch.setattr(orchestrator, "download_file", fake_download_file)
    dest = download_host_asset(tmp_path, c, exploit="elnino")
    assert captured["url"] == c["upstream"]["elnino_asset_url"]
    assert dest.name == "host.py"
    assert dest.read_bytes() == b"host payload"


def test_download_host_asset_elnino_missing_url_raises(tmp_path):
    c = cfg(elnino_asset_url="")
    with pytest.raises(DownloadError, match="ElNino host asset is not configured"):
        download_host_asset(tmp_path, c, exploit="elnino")


# --------------------------------------------------------------------------- #
# apply_autoload_overlay
# --------------------------------------------------------------------------- #
def test_apply_autoload_overlay_rewrites_args_and_injects_base(tmp_path):
    root = tmp_path
    (root / "index.html").write_text(
        '<html><head></head><body><script>args: ["old.elf"]</script></body></html>'
    )
    (root / "webkit-autoloader-installer.elf").write_bytes(b"installer")
    apply_autoload_overlay(root, "webkit-autoloader-installer.elf")
    text = (root / "index.html").read_text()
    assert 'args: ["webkit-autoloader-installer.elf"]' in text
    assert 'base href="/"' in text
    assert "force-ready.js" in text


def test_apply_autoload_overlay_copies_installer_when_chosen_missing(tmp_path):
    root = tmp_path
    (root / "index.html").write_text("<html><head></head><body></body></html>")
    (root / "some-installer-v1.elf").write_bytes(b"installer")
    apply_autoload_overlay(root, "pldmngr.elf")
    assert (root / "pldmngr.elf").read_bytes() == b"installer"
    assert 'base href="/"' in (root / "index.html").read_text()


# --------------------------------------------------------------------------- #
# _pick_autoload
# --------------------------------------------------------------------------- #
def test_pick_autoload_console_default(tmp_path):
    (tmp_path / "pldmngr.elf").write_bytes(b"x")
    c = cfg()
    assert _pick_autoload(tmp_path, c, "ps5") == "pldmngr.elf"


# --------------------------------------------------------------------------- #
# validate_staged_tree
# --------------------------------------------------------------------------- #
def test_validate_staged_tree_missing_and_ok(tmp_path):
    assert validate_staged_tree(tmp_path)  # non-empty problems on empty dir

    (tmp_path / "index.html").write_text("x")
    (tmp_path / "app.js").write_text("x")
    (tmp_path / "src").mkdir()
    for name in ("helper.js", "force-ready.js", "firmware.js"):
        (tmp_path / "src" / name).write_text("x")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "index.css").write_text("x")
    (tmp_path / "offsets").mkdir()
    (tmp_path / "offsets" / "13.60.js").write_text("x")
    (tmp_path / "payloads").mkdir()
    (tmp_path / "payloads" / "payloads.json").write_text("{}")
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared" / "elfldr-ps5-v1.elf").write_bytes(b"elf")
    (tmp_path / "shared" / "kexp-v1.bin").write_bytes(b"kexp")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "wobkot").mkdir()
    (tmp_path / "vendor" / "wobkot" / "wobkot.js").write_text("x")
    (tmp_path / "webkit-autoloader-installer.elf").write_bytes(b"inst")

    assert validate_staged_tree(tmp_path) == []


# --------------------------------------------------------------------------- #
# extract_host_asset
# --------------------------------------------------------------------------- #
def test_extract_host_asset_stages_and_restores_argv(tmp_path, monkeypatch):
    host_py = tmp_path / "host.py"
    host_py.write_text("print('hi')")
    staging = tmp_path / "stage"

    def fake_run_path(path, run_name=None):
        staging.mkdir(parents=True, exist_ok=True)
        (staging / "index.html").write_text("<html>extracted</html>")

    monkeypatch.setattr(orchestrator.runpy, "run_path", fake_run_path)
    argv_before = orchestrator.sys.argv
    extract_host_asset(host_py, staging)
    assert orchestrator.sys.argv == argv_before
    assert (staging / "index.html").read_text() == "<html>extracted</html>"


# --------------------------------------------------------------------------- #
# download_all (elnino, end to end, mocked network)
# --------------------------------------------------------------------------- #
def test_download_all_elnino_stages_and_swaps(tmp_path, monkeypatch):
    www_root = tmp_path / "www"
    c = cfg(
        elnino_asset_url="https://codeload.github.com/BreadJS/elnino/zip/refs/heads/main",
        elnino_asset_sha256="",
        elnino_ref="main",
        ftpsrv_url="https://github.com/ps5-payload-dev/ftpsrv/releases/download/v0.21.1/ftpsrv-ps5.elf",
        ftpsrv_sha256=hashlib.sha256(b"ftp").hexdigest(),
    )

    # Minimal valid ElNino zip: index.html + elfldr at root + ftpsrv payload.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("elnino-main/index.html", "<html></html>")
        z.writestr("elnino-main/elfldr-ps5-v1.elf", "elfldr")
        z.writestr("elnino-main/payloads/ftpsrv-ps5.elf", "ftp")
        z.writestr("elnino-main/some-installer.elf", "installer")
    zip_bytes = buf.getvalue()

    def fake_download_file(url, dest, sha256=None, progress=None):
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(zip_bytes if "elnino" in url else b"ftp")
        return hashlib.sha256(dest.read_bytes()).hexdigest()

    monkeypatch.setattr(orchestrator, "download_file", fake_download_file)
    monkeypatch.setattr(orchestrator, "verify_www", lambda root, req: [])
    monkeypatch.setattr(orchestrator, "compute_required_files", lambda cfg: [])
    monkeypatch.setattr(orchestrator, "create_manifest", lambda *a, **k: None)

    ok = download_all(www_root, lambda *a, **k: None, config=c, firmware="14.42")
    assert ok is True
    assert (www_root / "index.html").is_file()
    assert list(www_root.glob("elfldr*.elf"))
    assert (www_root / "payloads" / "ftpsrv-ps5.elf").is_file()
