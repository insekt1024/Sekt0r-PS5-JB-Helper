"""TDD: payload management for autoloading — remove / persist / honest verify."""
from pathlib import Path
import tempfile

import pytest

import ps5_jb_helper.payloads as pm
from ps5_jb_helper.payloads import PayloadError, PayloadManager


def _elf(name: str = "x.elf", size: int = 32) -> Path:
    d = Path(tempfile.mkdtemp())
    p = d / name
    p.write_bytes(b"\x7fELF" + b"\x00" * max(0, size - 4))
    return p


@pytest.fixture
def mgr(monkeypatch):
    saved = []
    monkeypatch.setattr(pm, "save_config", lambda cfg, path: saved.append((cfg, path)))
    m = PayloadManager(Path(tempfile.mkdtemp()), log=None)
    m._saved = saved
    return m


class TestRemoveUploaded:
    def test_removes_www_root_elf(self, mgr):
        mgr.register_uploaded(_elf("root.elf"))
        assert mgr.remove("root.elf") is True
        assert not (mgr.www / "root.elf").exists()

    def test_removes_payloads_dir_elf(self, mgr):
        mgr.dest_dir.mkdir(parents=True)
        (mgr.dest_dir / "down.elf").write_bytes(b"\x7fELF")
        assert mgr.remove("down.elf") is True
        assert not (mgr.dest_dir / "down.elf").exists()

    def test_missing_returns_false(self, mgr):
        assert mgr.remove("nope.elf") is False

    def test_remove_autoloaded_clears_selection(self, mgr):
        mgr.register_uploaded(_elf("gone.elf"))
        mgr.set_autoload("gone.elf")
        mgr.remove("gone.elf")
        assert mgr.get_autoload() is None
        assert pm.CFG["payloads"]["autoload_elf"] in (None, "")


class TestPersistAutoload:
    def test_set_autoload_saves_config(self, mgr):
        mgr.register_uploaded(_elf("pick.elf"))
        mgr.set_autoload("pick.elf")
        assert mgr._saved, "set_autoload must persist via save_config"

    def test_clear_autoload(self, mgr):
        mgr.register_uploaded(_elf("pick.elf"))
        mgr.set_autoload("pick.elf")
        mgr.set_autoload("")
        assert mgr.get_autoload() is None


class TestHonestVerify:
    def test_registered_matches(self, mgr):
        mgr.register_uploaded(_elf("v.elf"))
        assert mgr.verify("v.elf") is True

    def test_registered_tampered(self, mgr):
        mgr.register_uploaded(_elf("v.elf"))
        (mgr.www / "v.elf").write_bytes(b"TAMPERED")
        assert mgr.verify("v.elf") is False

    def test_unregistered_is_false(self, mgr):
        (mgr.www / "stray.elf").write_bytes(b"\x7fELF")
        assert mgr.verify("stray.elf") is False

    def test_digest_survives_new_manager(self, mgr):
        mgr.register_uploaded(_elf("v.elf"))
        m2 = PayloadManager(mgr.www, log=None)
        assert m2.verify("v.elf") is True
        (m2.www / "v.elf").write_bytes(b"OTHER")
        assert m2.verify("v.elf") is False

    def test_missing_false(self, mgr):
        assert mgr.verify("missing.elf") is False