"""Lane B tests: orchestrator host-asset staging (TASK-11..18, TDD RED first).

Covers the WebKit autoloader staging flow: pinned host.py download,
`--extract` staging, tree validation, autoload overlay, manifest identity,
and the full mocked download_all().
"""
import hashlib
import shutil
from pathlib import Path

import pytest

from ps5_jb_helper.config import DEFAULT_CONFIG
from ps5_jb_helper.download import DownloadError
from ps5_jb_helper import orchestrator
from ps5_jb_helper.orchestrator import download_all
from ps5_jb_helper.utils import compute_required_files, create_manifest, verify_www


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #
def _write_tree(root: Path, installer: str = "webkit-autoloader-installer_v0.8.4.elf") -> None:
    def w(rel, content="x"):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    index = (
        "<html><head><title>Wobkot</title></head><body>"
        '<script src="app.js"></script>'
        '<script src="src/helper.js"></script>'
        '<script src="src/force-ready.js"></script>'
        '<script src="src/firmware.js"></script>'
        '<link rel="stylesheet" href="assets/index.css">'
        '<script src="payloads/autoloader.js"></script>'
        '<script src="vendor/wobkot/wobkot.js"></script>'
        '<script src="offsets/13.60.js"></script>'
        "STANDALONE = {payloads: [{name: 'autoloader.js', url: 'payloads/autoloader.js',"
        " args: ['" + installer + "']}]};"
        "</body></html>"
    )
    w("index.html", index)
    w("app.js")
    w("src/helper.js")
    w("src/force-ready.js")
    w("src/firmware.js")
    w("assets/index.css")
    w("offsets/13.60.js")
    w("payloads/payloads.json", "{}")
    w("payloads/autoloader.js")
    w("payloads/relapse.js")
    w("payloads/poops.js")
    w("payloads/ftpsrv-ps5.elf")
    w("shared/elfldr-ps5-v0.27-b57d0e9.elf")
    w("shared/kexp-v0.8-24cf6e5.bin")
    w("vendor/wobkot/wobkot.js")
    w("src/wobkot_adapter.js")
    w(installer)


HOST_PY = '''
"""Fake upstream host.py: `--extract <dir>` writes the serve tree."""
import sys
from pathlib import Path

def w(out, rel):
    p = out / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        p.write_text("x", encoding="utf-8")

def main():
    argv = sys.argv[1:]
    out = Path(argv[argv.index("--extract") + 1])
    out.mkdir(parents=True, exist_ok=True)
    installer = "webkit-autoloader-installer_v0.8.4.elf"
    for rel in [
        "app.js", "src/helper.js", "src/force-ready.js", "src/firmware.js",
        "assets/index.css", "offsets/13.60.js", "payloads/payloads.json",
        "payloads/autoloader.js", "payloads/relapse.js", "payloads/poops.js",
        "shared/elfldr-ps5-v0.27-b57d0e9.elf", "shared/kexp-v0.8-24cf6e5.bin",
        "vendor/wobkot/wobkot.js", "src/wobkot_adapter.js", installer,
    ]:
        w(out, rel)
    index = (
        '<html><head><title>Wobkot</title></head><body>'
        '<script src="app.js"></script><script src="src/helper.js"></script>'
        '<script src="src/force-ready.js"></script><script src="src/firmware.js"></script>'
        '<link rel="stylesheet" href="assets/index.css">'
        '<script src="payloads/autoloader.js"></script>'
        '<script src="vendor/wobkot/wobkot.js"></script>'
        '<script src="offsets/13.60.js"></script>'
        "STANDALONE = {payloads: [{name: 'autoloader.js', url: 'payloads/autoloader.js',"
        " args: ['%s']}]};" % installer
        + "</body></html>"
    )
    (out / "index.html").write_text(index, encoding="utf-8")

if __name__ == "__main__":
    main()
'''


@pytest.fixture()
def bundle(tmp_path):
    """Local mock of the pinned upstream host.py asset."""
    b = tmp_path / "bundle"
    b.mkdir()
    (b / "host.py").write_text(HOST_PY, encoding="utf-8")
    yield b


@pytest.fixture()
def cfg(bundle):
    c = {
        "upstream": dict(DEFAULT_CONFIG["upstream"]),
        "payloads": {
            "max_upload_mb": 64,
            "autoload_elf": None,
            "required": ["ftpsrv-ps5.elf"],
            "optional": [],
            "registry": {},
        },
    }
    c["upstream"]["host_asset_url"] = (bundle / "host.py").as_uri()
    c["upstream"]["host_asset_sha256"] = hashlib.sha256((bundle / "host.py").read_bytes()).hexdigest()
    # The mock downloader serves this exact content for non-bundle URLs.
    c["upstream"]["ftpsrv_sha256"] = hashlib.sha256(b"upstream-bytes:ftpsrv-ps5.elf").hexdigest()
    return c


@pytest.fixture()
def www(tmp_path):
    w = tmp_path / "www"
    w.mkdir()
    yield w
    if w.exists():
        shutil.rmtree(w, ignore_errors=True)


def _patch_download(monkeypatch, bundle):
    """Monkeypatch download_file to serve the local bundle (no network)."""
    def fake_download(url, dest, **kwargs):
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        name = Path(url).name
        src = bundle / name
        if src.is_file():
            shutil.copyfile(src, dest)
        else:
            dest.write_bytes(("upstream-bytes:" + name).encode())
        got = hashlib.sha256(dest.read_bytes()).hexdigest()
        sha = kwargs.get("sha256")
        if sha and sha.lower() != got:
            raise DownloadError(f"SHA-256 mismatch for {url}")
        return got

    monkeypatch.setattr(orchestrator, "download_file", fake_download)


# --------------------------------------------------------------------------- #
# TASK-12: pinned host asset download
# --------------------------------------------------------------------------- #
def test_download_host_asset_verifies_sha(tmp_path, cfg, bundle, monkeypatch):
    _patch_download(monkeypatch, bundle)
    staging = tmp_path / "www_new"
    staging.mkdir()

    host_py = orchestrator.download_host_asset(staging, cfg)

    assert host_py.is_file() and host_py.name == "host.py"
    assert hashlib.sha256(host_py.read_bytes()).hexdigest() == cfg["upstream"]["host_asset_sha256"]


def test_download_host_asset_rejects_bad_sha(tmp_path, cfg, bundle, monkeypatch):
    _patch_download(monkeypatch, bundle)
    cfg["upstream"]["host_asset_sha256"] = "0" * 64
    staging = tmp_path / "www_new"
    staging.mkdir()
    with pytest.raises(DownloadError):
        orchestrator.download_host_asset(staging, cfg)


# --------------------------------------------------------------------------- #
# TASK-12: extract staging via `--extract`
# --------------------------------------------------------------------------- #
def test_extract_host_asset_writes_tree(tmp_path, cfg, bundle):
    """Real subprocess extraction of the stub host.py into staging."""
    staging = tmp_path / "www_new"
    staging.mkdir()
    shutil.copyfile(bundle / "host.py", staging / "host.py")
    orchestrator.extract_host_asset(staging / "host.py", staging)
    assert (staging / "index.html").is_file()
    assert (staging / "offsets" / "13.60.js").is_file()
    assert list(staging.glob("*-installer*.elf"))


# --------------------------------------------------------------------------- #
# TASK-13: validate extracted tree
# --------------------------------------------------------------------------- #
def test_validate_staged_tree_fixture(tmp_path):
    root = tmp_path / "tree"
    _write_tree(root)
    assert orchestrator.validate_staged_tree(root) == []


def test_validate_staged_tree_missing_asset(tmp_path):
    root = tmp_path / "tree"
    _write_tree(root)
    shutil.rmtree(root / "vendor" / "wobkot")
    problems = orchestrator.validate_staged_tree(root)
    assert problems and any("vendor/wobkot" in p for p in problems)


def test_validate_staged_tree_missing_installer(tmp_path):
    root = tmp_path / "tree"
    _write_tree(root)
    for f in root.glob("*-installer*.elf"):
        f.unlink()
    problems = orchestrator.validate_staged_tree(root)
    assert problems and any("installer" in p for p in problems)


# --------------------------------------------------------------------------- #
# TASK-14/15: required set + verify_www on the new tree
# --------------------------------------------------------------------------- #
def test_compute_required_files_new_flow(cfg):
    req = compute_required_files(cfg)
    assert "index.html" in req
    # Loader binaries (elfldr/kexp) are resolved by glob in validate_staged_tree,
    # not pinned here — so they must not appear as literal hardcoded entries.
    assert not any("elfldr-ps5-v0.27-b57d0e9.elf" in n for n in req)
    assert not any("kexp-v0.8-24cf6e5.bin" in n for n in req)


def test_verify_www_new_staged_tree(tmp_path, cfg):
    root = tmp_path / "tree"
    _write_tree(root)
    # overlay step: base href + force-ready.js reference injected
    orchestrator.inject_base_href(root / "index.html")
    problems = verify_www(root, compute_required_files(cfg))
    assert problems == []


def test_verify_www_missing_entry_file(tmp_path, cfg):
    root = tmp_path / "tree"
    _write_tree(root)
    (root / "index.html").unlink()
    problems = verify_www(root, compute_required_files(cfg))
    assert problems and any("index.html" in p for p in problems)


# --------------------------------------------------------------------------- #
# TASK-16: autoload overlay rewrite
# --------------------------------------------------------------------------- #
def test_autoload_overlay_rewrites_args(tmp_path):
    root = tmp_path / "tree"
    _write_tree(root)
    chosen = "custom.elf"
    orchestrator.apply_autoload_overlay(root, chosen)
    text = (root / "index.html").read_text(encoding="utf-8")
    assert f'args: ["{chosen}"]' in text or f'args:["{chosen}"]' in text
    assert (root / chosen).is_file(), "overlay must place payload at www root"


def test_autoload_overlay_default_installer(tmp_path):
    root = tmp_path / "tree"
    _write_tree(root)
    installer = "webkit-autoloader-installer_v0.8.4.elf"
    orchestrator.apply_autoload_overlay(root, installer)
    text = (root / "index.html").read_text(encoding="utf-8")
    assert f'args: ["{installer}"]' in text
    assert (root / installer).is_file()


# --------------------------------------------------------------------------- #
# TASK-17: manifest identity fields
# --------------------------------------------------------------------------- #
def test_create_manifest_records_upstream_identity(tmp_path, cfg):
    _write_tree(tmp_path / "www")
    mp = tmp_path / "manifest.json"
    create_manifest(tmp_path / "www", mp, cfg, "deadbeef")
    import json
    data = json.loads(mp.read_text())
    assert data["exploit_repo"] == cfg["upstream"]["exploit_repo"]
    assert data["exploit_ref"] == cfg["upstream"]["exploit_ref"]
    assert data["installer_sha256"] == "deadbeef"


# --------------------------------------------------------------------------- #
# TASK-18: full mocked staging
# --------------------------------------------------------------------------- #
def test_download_all_full_flow(www, cfg, bundle, monkeypatch):
    _patch_download(monkeypatch, bundle)
    logs = []
    assert download_all(www, lambda m, level="info": logs.append(m), config=cfg) is True

    problems = verify_www(www, compute_required_files(cfg))
    assert problems == []
    assert orchestrator.validate_staged_tree(www) == []
    installer = next(www.glob("*-installer*.elf"), None)
    assert installer is not None and installer.parent == www
    manifest = www.parent / "manifest.json"
    assert manifest.is_file()
    import json
    data = json.loads(manifest.read_text())
    assert data["installer_sha256"]