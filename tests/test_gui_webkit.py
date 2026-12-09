"""TDD: PySide6 GUI — Lane E (TASK-31..38). Each class = one task."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from pathlib import Path

import pytest
from PySide6.QtCore import QMimeData, QUrl, Qt
from PySide6.QtWidgets import QApplication

import ps5_jb_helper.gui.pyside6 as gui
import ps5_jb_helper.payloads as pm
from ps5_jb_helper.config import CFG, CONFIG_FILE, load_config


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture
def win(qapp, monkeypatch, tmp_path):
    monkeypatch.setattr(gui, "save_config", lambda cfg, path: None)
    monkeypatch.setattr(pm, "save_config", lambda cfg, path: None)
    monkeypatch.setattr(gui, "WWW", tmp_path)
    prior = CFG["payloads"].get("autoload_elf")
    monkeypatch.setitem(CFG["payloads"], "autoload_elf", prior)
    monkeypatch.setitem(CFG["payloads"], "auto_install", CFG["payloads"].get("auto_install", True))
    w = gui.AppWindow()
    yield w
    w.close()


def _elf(path: Path, n: int = 32) -> Path:
    path.write_bytes(b"\x7fELF" + b"\x00" * n)
    return path


class _DropEv:
    """Duck-typed stand-in for QDropEvent (avoids Qt ctor fragility in tests)."""

    def __init__(self, urls):
        self._urls = urls
        self.accepted = False

    def mimeData(self):
        m = QMimeData()
        m.setUrls(self._urls)
        return m

    def accept(self):
        self.accepted = True


class TestTask31_PayloadPane:
    def test_payload_widgets_exist(self, win):
        assert win.btn_add_payload is not None
        assert win.tbl_payloads is not None
        assert win.btn_add_payload.text() != ""

    def test_add_button_registers_valid_elf(self, win, monkeypatch, tmp_path):
        elf = _elf(tmp_path / "MyTool.elf")
        monkeypatch.setattr(
            gui.QFileDialog, "getOpenFileName",
            staticmethod(lambda *a, **k: (str(elf), "")),
        )
        win.btn_add_payload.click()
        assert (tmp_path / "MyTool.elf").is_file()
        names = [win.tbl_payloads.item(r, 0).text() for r in range(win.tbl_payloads.rowCount())]
        assert "MyTool.elf" in names

    def test_add_button_rejects_non_elf_and_logs(self, win, monkeypatch, tmp_path):
        bad = tmp_path / "bad.elf"
        bad.write_bytes(b"NOPE")
        monkeypatch.setattr(
            gui.QFileDialog, "getOpenFileName",
            staticmethod(lambda *a, **k: (str(bad), "")),
        )
        win.btn_add_payload.click()
        win._drain()
        assert "rejected" in win.txt_log.toPlainText().lower()
        names = [win.tbl_payloads.item(r, 0).text() for r in range(win.tbl_payloads.rowCount())]
        assert "bad.elf" not in names


class TestTask32_DragDrop:
    def test_window_accepts_drops(self, win):
        assert win.acceptDrops() is True

    def test_dropped_elf_registered(self, win, tmp_path):
        elf = _elf(tmp_path / "Dropped.elf", 8)
        ev = _DropEv([QUrl.fromLocalFile(str(elf))])
        win.dropEvent(ev)
        assert ev.accepted
        assert (tmp_path / "Dropped.elf").is_file()
        names = [win.tbl_payloads.item(r, 0).text() for r in range(win.tbl_payloads.rowCount())]
        assert "Dropped.elf" in names

    def test_non_elf_ignored(self, win, tmp_path):
        txt = tmp_path / "notes.txt"
        txt.write_text("x", encoding="utf-8")
        ev = _DropEv([QUrl.fromLocalFile(str(txt))])
        win.dropEvent(ev)
        assert not ev.accepted


class TestTask33_ConsoleStatus:
    def test_console_status_text_hit(self):
        from ps5_jb_helper.i18n import create_i18n

        t = create_i18n(Path(gui.I18N_DIR), "en").t
        txt = gui.console_status_text(
            {"fw_version": "9.00", "exploit": "relapse", "ts": "12:00:00"}, t,
        )
        assert "9.00" in txt and "12:00:00" in txt

    def test_console_status_text_idle(self):
        assert gui.console_status_text(None, lambda k, **kw: k) != ""

    def test_label_updates_from_stub_server(self, win):
        class _S:
            last_console = {"fw_version": "13.60", "exploit": "relapse", "ts": "10:00:00"}

        win.servers = [_S()]
        win.refresh_console_status()
        assert "13.60" in win.lbl_console.text()


class TestTask34_AutoloadControls:
    def test_combo_lists_elves(self, win, tmp_path):
        _elf(tmp_path / "a-installer.elf", 4)
        _elf(tmp_path / "b.elf", 4)
        win.refresh_payloads()
        items = {win.cmb_autoload.itemText(i) for i in range(win.cmb_autoload.count())}
        assert items == {"a-installer.elf", "b.elf"}

    def test_selection_persists_autoload_elf(self, win, tmp_path):
        _elf(tmp_path / "pick.elf", 4)
        win.refresh_payloads()
        win.cmb_autoload.setCurrentText("pick.elf")
        assert CFG["payloads"]["autoload_elf"] == "pick.elf"

    def test_auto_install_checkbox_persists(self, win):
        win.chk_auto_install.setChecked(False)
        assert CFG["payloads"]["auto_install"] is False


class TestTask35_VersionDisplay:
    def test_with_manifest(self):
        txt = gui.served_version_text(
            {"upstream": {"exploit_ref": "v0.8.4"}}, {"downloaded_at": "2026-12-06 10:00"}
        )
        assert "v0.8.4" in txt and "2026-12-06" in txt

    def test_without_manifest(self):
        txt = gui.served_version_text({"upstream": {"exploit_ref": "v0.8.4"}}, None)
        assert "v0.8.4" in txt and "—" in txt


class TestTask36_FirmwareWarning:
    def test_unsupported_detected(self):
        assert gui.fw_unsupported("14.00", CFG) is True

    def test_supported_ok(self):
        assert gui.fw_unsupported("13.60", CFG) is False
        assert gui.fw_unsupported("3.00", CFG) is False

    def test_empty_ok(self):
        assert gui.fw_unsupported("", CFG) is False

    def test_warning_label_on_unsupported(self, win):
        win.refresh_console_status({"fw_version": "14.00", "exploit": "relapse", "ts": "10:00"})
        assert "14.00" in win.lbl_fw_info.text()


class TestTask37_I18nEN:
    KEYS = [
        "payloads", "add_payload", "remove_payload", "autoload", "auto_install", "console_idle",
        "console_hit", "served_version", "fw_unsupported", "upload_ok",
        "upload_fail", "payload_active", "firmware_info",
    ]

    def test_keys_present_and_translated(self):
        from ps5_jb_helper.i18n import create_i18n

        i = create_i18n(Path(gui.I18N_DIR), "en")
        for k in self.KEYS:
            assert i.t(k) != k, f"missing EN string: {k}"


class TestTask38_I18nFA:
    def test_fa_rtl_and_strings(self, win):
        from ps5_jb_helper.i18n import create_i18n

        i = create_i18n(Path(gui.I18N_DIR), "fa")
        assert i.is_rtl
        for k in ("add_payload", "autoload", "console_hit", "fw_unsupported"):
            assert i.t(k) and i.t(k) != f"{k}"
        win.toggle_lang()  # en -> fa on the window
        assert win.layoutDirection() == Qt.RightToLeft
        assert win.btn_add_payload.text() == i.t("add_payload")


class TestLaneA_ConfigDisk:
    def test_disk_config_matches_autoloader_defaults(self):
        cfg = load_config(CONFIG_FILE)
        assert cfg["firmware"]["min_version"] == "3.00"
        assert "3.00" in cfg["firmware"]["supported"]
        assert cfg["upstream"]["host_asset_url"].endswith("webkit-autoloader-host_v0.8.4.py")

class TestTask39_GUIRemove:
    """GUI payload removal: button, selection guard, autoload cleanup."""

    def test_remove_button_exists(self, win):
        assert hasattr(win, "btn_remove_payload")
        assert win.t("remove_payload") in win.btn_remove_payload.text()

    def test_remove_deletes_uploaded_elf(self, win, tmp_path):
        src = tmp_path / "victim.elf"
        src.write_bytes(bytes([127]) + b'ELF' + bytes(32))
        win.add_payload_file(str(src))
        gone = gui.WWW / "victim.elf"
        assert gone.is_file()
        win.tbl_payloads.selectRow(0)
        win.on_remove_payload()
        assert not gone.exists()
        assert win.tbl_payloads.rowCount() == 0

    def test_remove_clears_persisted_autoload(self, win, tmp_path, monkeypatch):
        src = tmp_path / "auto.elf"
        src.write_bytes(bytes([127]) + b'ELF' + bytes(32))
        win.add_payload_file(str(src))
        win.cmb_autoload.setCurrentText("auto.elf")
        assert gui.CFG["payloads"]["autoload_elf"] == "auto.elf"
        win.tbl_payloads.selectRow(0)
        win.on_remove_payload()
        assert not gui.CFG["payloads"]["autoload_elf"]
        assert win.cmb_autoload.currentText() == ""

    def test_remove_no_selection_is_noop(self, win, tmp_path):
        src = tmp_path / "keep.elf"
        src.write_bytes(bytes([127]) + b'ELF' + bytes(32))
        win.add_payload_file(str(src))
        win.tbl_payloads.selectRow(-1)
        win.on_remove_payload()
        assert (gui.WWW / "keep.elf").is_file()
