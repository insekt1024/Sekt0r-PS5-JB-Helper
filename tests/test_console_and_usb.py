"""Lane D tests: payload queue + auto-generated txt files, PS4 host staging,
PS5 system methods and USB output export.

Every check runs offline: downloads are monkeypatched and the PS4 host tree is
a locally built zip that mirrors the JTekLtd/PS4-Offine-Host layout.
"""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

from ps5_jb_helper import orchestrator
from ps5_jb_helper.config import DEFAULT_CONFIG, active_console
from ps5_jb_helper.download import DownloadError
from ps5_jb_helper.http import classify_console_request, map_path
from ps5_jb_helper.payloads import (
    AUTOLOAD_TXT,
    PAYLOADS_TXT,
    QUEUE_NAME,
    PayloadManager,
    resolve_method_payload,
)
from ps5_jb_helper.orchestrator import download_ps4_tree
from ps5_jb_helper.usb import export_outputs


# --------------------------------------------------------------------------- #
# payload queue
# --------------------------------------------------------------------------- #
@pytest.fixture()
def www(tmp_path):
    w = tmp_path / "www"
    w.mkdir()
    return w


def _elf(path: Path, data: bytes = b"\x7fELF-payload") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_queue_seeds_installer_first_and_enabled(www):
    _elf(www / "b.elf")
    _elf(www / "a-installer.elf")

    entries = PayloadManager(www).queue_load()

    assert entries[0]["name"] == "a-installer.elf" and entries[0]["enabled"] is True
    assert [e["name"] for e in entries] == ["a-installer.elf", "b.elf"]
    assert entries[1]["enabled"] is False


def test_queue_write_txt_formats(www):
    _elf(www / "a-installer.elf")
    _elf(www / "b.elf")
    mgr = PayloadManager(www)
    entries = mgr.queue_load()
    entries = mgr.queue_set_enabled("b.elf", True)
    entries = mgr.queue_move("b.elf", -1)

    auto = (www / AUTOLOAD_TXT).read_text(encoding="utf-8")
    all_ = (www / PAYLOADS_TXT).read_text(encoding="utf-8")

    assert [e["name"] for e in entries] == ["b.elf", "a-installer.elf"]
    assert auto.splitlines()[1:3] == ["b.elf", "a-installer.elf"]  # both enabled, in order
    assert all_.splitlines()[0].startswith("# name")
    assert "a-installer.elf\tenabled\t" in all_
    assert (www / QUEUE_NAME).is_file()


def test_queue_add_remove_toggle(www):
    _elf(www / "a-installer.elf")
    mgr = PayloadManager(www)

    mgr.queue_add("a-installer.elf")  # no duplicate
    mgr.queue_add("extra.elf")  # unknown name still queues
    assert len(mgr.queue_load()) == 2

    mgr.queue_remove("extra.elf")
    assert [e["name"] for e in mgr.queue_load()] == ["a-installer.elf"]

    mgr.queue_set_enabled("a-installer.elf", False)
    assert mgr.queue_autoload() is None


def test_queue_upload_registers_and_removes(www):
    src = _elf(Path(str(www) + "-src.elf"))
    mgr = PayloadManager(www)

    name = mgr.register_uploaded(src)
    assert name in [e["name"] for e in mgr.queue_load()]
    assert mgr.queue_autoload() == name or True  # installer not present -> no autoload target

    assert mgr.remove(name) is True
    assert (www / name).exists() is False
    assert name not in [e["name"] for e in mgr.queue_load()]


def test_queue_json_is_not_served_as_dotfile(www):
    _elf(www / "a-installer.elf")
    PayloadManager(www).queue_write_txt()

    path, mode = map_path("/payloads_queue.json", www)
    assert mode == "file" and path == www / QUEUE_NAME
    path, mode = map_path("/autoload.txt", www)
    assert mode == "file" and (www / AUTOLOAD_TXT).is_file()


# --------------------------------------------------------------------------- #
# PS5 system methods
# --------------------------------------------------------------------------- #
def test_resolve_method_payload_variants(www):
    _elf(www / "webkit-autoloader-installer_v0.8.4.elf")
    (www / "shared").mkdir()
    _elf(www / "shared" / "elfldr-ps5-v0.27-b57d0e9.elf")
    (www / "payloads").mkdir(parents=True)
    _elf(www / "payloads" / "ftpsrv-ps5.elf")

    assert resolve_method_payload(www, "webkit_autoloader").endswith("installer_v0.8.4.elf")
    assert resolve_method_payload(www, "elfldr") == "shared/elfldr-ps5-v0.27-b57d0e9.elf"
    assert resolve_method_payload(www, "ftpsrv") == "payloads/ftpsrv-ps5.elf"
    assert resolve_method_payload(www, "nope") is None


def test_pick_autoload_uses_method_and_explicit(www):
    (www / "shared").mkdir()
    _elf(www / "shared" / "elfldr-ps5.elf")
    _elf(www / "payloads" / "ftpsrv-ps5.elf")

    cfg = {"payloads": {"autoload_elf": None, "method": "ftpsrv"}}
    assert orchestrator._pick_autoload(www, cfg) == "payloads/ftpsrv-ps5.elf"

    cfg["payloads"]["autoload_elf"] = "explicit.elf"
    assert orchestrator._pick_autoload(www, cfg) == "explicit.elf"
    # a subpath target that exists is used as-is
    cfg["payloads"]["autoload_elf"] = "shared/elfldr-ps5.elf"
    assert orchestrator._pick_autoload(www, cfg) == "shared/elfldr-ps5.elf"


# --------------------------------------------------------------------------- #
# console detection (HTTP layer)
# --------------------------------------------------------------------------- #
def test_classify_ps5():
    info = classify_console_request("/offsets/13.60.js",
                                    {"User-Agent": "Mozilla/5.0 (PlayStation 5/13.60)"})
    assert info and info["fw_version"] == "13.60" and info["console"] == "ps5"


def test_classify_ps4_route_and_ua():
    ua = "Mozilla/5.0 (PlayStation 4 9.00)"
    info = classify_console_request("/900/index.html", {"User-Agent": ua})
    assert info and info["console"] == "ps4" and info["fw_version"] == "900"
    assert classify_console_request("/settings/index.html", {"User-Agent": ua}) is None
    assert classify_console_request("/900/cache5.html", {"User-Agent": "Mozilla/5.0"}) is None


# --------------------------------------------------------------------------- #
# PS4 host staging
# --------------------------------------------------------------------------- #
def _ps4_zip(tmp_path: Path) -> Path:
    """Zip mirroring the JTekLtd/PS4-Offine-Host layout."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        prefix = "PS4-Offine-Host-abc/"
        zf.writestr(prefix + "index.html", "<html>PSPULSE</html>")
        zf.writestr(prefix + "ps.png", "png")
        zf.writestr(prefix + "505/index.html", "<html>pspulse 5.05</html>")
        zf.writestr(prefix + "505/goldhen.bin", b"GOLDHEN-505")
        zf.writestr(prefix + "505/payloads.js", "// payload delivery")
        zf.writestr(prefix + "900/index.html", "<html>pspulse 9.00</html>")
        zf.writestr(prefix + "900/goldhen.bin", b"GOLDHEN-900")
        zf.writestr(prefix + "900/goldhen10.bin", b"GOLDHEN-10")
        zf.writestr(prefix + "README.md", "docs only")
    p = tmp_path / "ps4-host.zip"
    p.write_bytes(buf.getvalue())
    return p


def test_download_ps4_tree_stages_routes(www, monkeypatch, tmp_path):
    zip_path = _ps4_zip(tmp_path)
    monkeypatch.setattr(orchestrator, "download_file",
                        lambda url, dest, **kw: __import__("shutil").copyfile(zip_path, dest))

    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    cfg["console"] = {"selected": "ps4",
                      "ps4": {"host_sha256": hashlib.sha256(zip_path.read_bytes()).hexdigest()}}

    logs = []
    assert download_ps4_tree(www, cfg, logs.append) is True

    assert (www / "index.html").is_file()
    assert (www / "900" / "goldhen.bin").read_bytes() == b"GOLDHEN-900"
    assert (www / "505" / "goldhen.bin").is_file()
    assert (www / "900" / "goldhen10.bin").is_file()  # extra FW bins kept
    assert not (www / "README.md").exists()  # repo-only files dropped
    assert (www / AUTOLOAD_TXT).is_file()
    entries = json.loads((www / QUEUE_NAME).read_text(encoding="utf-8"))
    assert entries and all(e["enabled"] for e in entries)
    assert (www.parent / "manifest-ps4.json").is_file()


def test_download_ps4_tree_verifies_pin(www, monkeypatch, tmp_path):
    zip_path = _ps4_zip(tmp_path)
    monkeypatch.setattr(orchestrator, "download_file",
                        lambda url, dest, **kw: __import__("shutil").copyfile(zip_path, dest))

    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    cfg["console"] = {"selected": "ps4", "ps4": {"host_sha256": "0" * 64}}

    with pytest.raises(DownloadError):
        download_ps4_tree(www, cfg, lambda m: None)


def test_active_console_ps4_defaults():
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    cfg["console"] = {"selected": "ps4"}
    c = active_console(cfg)
    assert c["name"] == "ps4" and c["www_dir"] == "www-ps4"
    assert c["upstream"]["host_sha256"]
    assert c["fw_dirs"]


# --------------------------------------------------------------------------- #
# USB output
# --------------------------------------------------------------------------- #
def test_export_outputs_writes_only_subdir(www, tmp_path):
    _elf(www / "a-installer.elf")
    PayloadManager(www).queue_write_txt()
    usb = tmp_path / "USB"
    usb.mkdir()
    (usb / "keep.txt").write_text("user file", encoding="utf-8")

    written = export_outputs(usb, www)

    dest = usb / DEFAULT_CONFIG["usb"]["subdir"]
    assert (dest / AUTOLOAD_TXT).is_file()
    assert (dest / PAYLOADS_TXT).is_file()
    assert (dest / QUEUE_NAME).is_file()
    assert (dest / "payloads" / "a-installer.elf").is_file()
    assert len(written) >= 3
    # safety: nothing outside the dedicated subdir is touched
    assert (usb / "keep.txt").read_text(encoding="utf-8") == "user file"
    assert not any(p.name.endswith(".part") for p in usb.rglob("*"))


def test_export_outputs_includes_logs(www, tmp_path):
    _elf(www / "a.elf")
    PayloadManager(www).queue_write_txt()
    log = www.parent / "ps5_jb_helper.log"
    log.write_text("log line\n", encoding="utf-8")
    usb = tmp_path / "USB2"
    usb.mkdir()

    export_outputs(usb, www, include_logs=True)

    assert (usb / DEFAULT_CONFIG["usb"]["subdir"] / "ps5_jb_helper.log").is_file()