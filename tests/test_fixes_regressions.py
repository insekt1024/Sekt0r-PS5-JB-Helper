"""Regression tests for the GUI reentrancy + config-clobber bugs.

1. Qt GUI: refresh_payloads must not re-fire on_autoload_changed (the old
   blockSignals(False) -> setCurrentText sequence recursed ~330 deep and
   interleaved save_config writes, truncating config.json to 0 bytes).
2. save_config must be atomic: a failed write leaves the old file intact.
"""
import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication

import ps5_jb_helper.gui.pyside6 as gui
import ps5_jb_helper.payloads as pm
from ps5_jb_helper.config import CFG, save_config


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def win(qapp, monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "save_config", lambda cfg, path: None)
    monkeypatch.setattr(pm, "save_config", lambda cfg, path: None)
    monkeypatch.setattr(gui, "WWW", tmp_path)
    prior = CFG["payloads"].get("autoload_elf")
    monkeypatch.setitem(CFG["payloads"], "autoload_elf", prior)
    w = gui.AppWindow()
    yield w
    w.close()


def test_refresh_payloads_does_not_reenter_autoload_slot(win, monkeypatch, tmp_path):
    (tmp_path / "my-installer.elf").write_bytes(b"\x7fELF" + b"\x00" * 32)
    monkeypatch.setitem(CFG["payloads"], "autoload_elf", "my-installer.elf")
    calls = []
    orig = gui.AppWindow.on_autoload_changed
    monkeypatch.setattr(
        gui.AppWindow, "on_autoload_changed",
        lambda self, name: (calls.append(name), orig(self, name)),
    )
    for _ in range(5):
        win.refresh_payloads()
    assert calls == [], f"reentrant slot fired {len(calls)}x"
    assert win.cmb_autoload.currentText() == "my-installer.elf"
    assert win.cmb_autoload.count() == 1


def test_autoload_slot_still_fires_on_user_selection(win, tmp_path):
    """The user picking a payload manually must still persist the choice."""
    (tmp_path / "picked.elf").write_bytes(b"\x7fELF" + b"\x00" * 32)
    win.refresh_payloads()
    saved = []
    orig_set = pm.PayloadManager.set_autoload
    monkey = lambda self, name: (saved.append(name), orig_set(self, name))
    pm.PayloadManager.set_autoload = monkey
    try:
        win.cmb_autoload.setCurrentText("picked.elf")  # user action: emits
    finally:
        pm.PayloadManager.set_autoload = orig_set
    assert saved == ["picked.elf"]


def test_save_config_atomic(tmp_path):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text('{"a": 1}', encoding="utf-8")
    assert save_config({"a": {"b": 2}}, cfg_path) is True
    assert json.loads(cfg_path.read_text(encoding="utf-8")) == {"a": {"b": 2}}
    assert not (tmp_path / "config.json.tmp").exists()


def test_save_config_failure_keeps_old_file(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.json"
    original = '{"keep": "me"}'
    cfg_path.write_text(original, encoding="utf-8")

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(json, "dumps", boom)
    assert save_config({"new": 1}, cfg_path) is False
    assert cfg_path.read_text(encoding="utf-8") == original