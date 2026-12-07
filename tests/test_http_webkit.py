"""Lane C tests: serving the new upstream serve tree + console classification."""
import socket
import threading
import time
import urllib.request
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

from ps5_jb_helper.http import (
    WebServer, ExploitHandler, map_path, classify_console_request,
)
from ps5_jb_helper.config import DEFAULT_CONFIG

CFG = DEFAULT_CONFIG


@pytest.fixture()
def tree(tmp_path):
    """Minimal-but-valid staged upstream tree for HTTP tests."""
    root = tmp_path / "www"
    root.mkdir()

    def w(rel: str, content: str = ""):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    w("index.html",
      '<html><head><base href="/"><script src="app.js"></script>'
      '<script src="src/force-ready.js"></script></head><body>WAK</body></html>')
    w("app.js", "//app")
    w("src/helper.js", "//helper")
    w("src/force-ready.js", "//force-ready")
    w("src/firmware.js", "//fw")
    w("assets/index.css", "body{}")
    w("offsets/13.60.js", "//offsets")
    w("payloads/payloads.json", "{}")
    w("payloads/ftpsrv-ps5.elf", "")
    w("shared/elfldr-ps5-v0.27-b57d0e9.elf", "")
    w("shared/kexp-v0.8-24cf6e5.bin", "")
    w("vendor/wobkot/wobkot.js", "//wobkot")
    w("webkit-autoloader-installer_v0.8.4.elf", "")
    return root


@pytest.fixture()
def srv(tree):
    """A live loopback WebServer over the staged tree."""
    logs = []

    def log(msg, level="info"):
        logs.append((msg, level))

    server = WebServer("127.0.0.1", 0, tree, log)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    server._test_logs = logs
    yield server
    server.shutdown()
    server.server_close()


def _get(server, path, headers=None):
    url = f"http://127.0.0.1:{server.server_address[1]}{path}"
    req = urllib.request.Request(url, headers=headers or {})
    return urllib.request.urlopen(req, timeout=5)


# --- TASK-19/20/21: serving the new tree -------------------------------- #
def test_serve_installer_elf_octet_stream_nostore(srv):
    r = _get(srv, "/webkit-autoloader-installer_v0.8.4.elf")
    body = r.read()
    r.close()
    assert r.status == 200
    assert r.headers.get("Content-Type") == "application/octet-stream"
    assert r.headers.get("Cache-Control") == "no-store"
    assert isinstance(body, bytes)


def test_serve_payloads_elf_at_root(srv):
    r = _get(srv, "/payloads/ftpsrv-ps5.elf")
    assert r.status == 200
    assert r.headers.get("Content-Type") == "application/octet-stream"
    r.close()


def test_serve_offsets_js_and_vendor(srv):
    for path in ("/offsets/13.60.js", "/vendor/wobkot/wobkot.js", "/src/firmware.js"):
        r = _get(srv, path)
        assert r.status == 200
        assert r.headers.get("Content-Type", "").startswith("text/javascript")
        r.close()


def test_missing_assets_404(srv):
    for path in ("/nope.js", "/offsets/99.99.js", "/vendor/wobkot/absent.js"):
        try:
            _get(srv, path)
            raised = False
        except urllib.error.HTTPError as e:
            raised = e.code == 404
        assert raised, path


def test_traversal_still_blocked(srv):
    for path in ("/../../secret.txt", "/%2e%2e/secret.txt"):
        try:
            _get(srv, path)
            raised = False
        except urllib.error.HTTPError as e:
            raised = e.code == 404
        assert raised, path


def test_deep_guide_page_spa(srv):
    r = _get(srv, "/document/en/ps5/")
    body = r.read()
    r.close()
    assert r.status == 200
    assert b"WAK" in body


def test_map_path_regression_old_behavior(srv):
    f, m = map_path("/src/firmware.js", srv.www_root)
    assert m == "file" and f is not None
    f, m = map_path("/missing.css", srv.www_root)
    assert m == "404" and f is None


# --- TASK-22: console request classifier -------------------------------- #
def test_classify_ps5_ua_offsets_request():
    info = classify_console_request(
        "/offsets/13.60.js", {"User-Agent": "PlayStation 5/13.60"}
    )
    assert info is not None
    assert info["fw_version"] == "13.60"


def test_classify_offsets_path_alone_is_enough():
    info = classify_console_request("/offsets/7.02.js", {"User-Agent": "curl/8"})
    assert info is not None
    assert info["fw_version"] == "7.02"
    assert info["exploit"] in ("relapse", "poops")


def test_classify_desktop_browser_ignored():
    assert classify_console_request("/document/en/ps5/", {"User-Agent": "Mozilla/5.0"}) is None


def test_classify_unrelated_path_ignored():
    assert classify_console_request("/app.js", {"User-Agent": "PlayStation 5/9.00"}) is None


def test_classify_fw_outside_map_still_relapse():
    info = classify_console_request("/offsets/3.00.js", {"User-Agent": "PlayStation 5/3.00"})
    assert info is not None
    assert info["exploit"] == "relapse"


# --- TASK-23/24: wiring + last_console snapshot ------------------------- #
def test_last_console_populated_by_offsets_request(srv):
    assert srv.last_console is None
    r = _get(srv, "/offsets/13.60.js", {"User-Agent": "PlayStation 5/13.60"})
    r.read()
    r.close()
    info = srv.last_console
    assert info is not None
    assert info["fw_version"] == "13.60"
    assert any("PS5 connected" in m for m, _ in srv._test_logs)


def test_last_console_snapshot_is_copy(srv):
    _get(srv, "/offsets/13.60.js", {"User-Agent": "PlayStation 5/13.60"}).read()
    snap = srv.last_console
    snap["fw_version"] = "mutated"
    assert srv.last_console["fw_version"] == "13.60"