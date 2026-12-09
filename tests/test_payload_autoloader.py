"""TDD: Payload upload / autoloader — each class = one task."""

from pathlib import Path
import tempfile

import pytest

import ps5_jb_helper.payloads as pm
from ps5_jb_helper.payloads import PayloadError, PayloadManager


def _elf(name: str = "x.elf", size: int = 32) -> Path:
    """An ELF whose TOTAL size is `size` (magic included)."""
    d = Path(tempfile.mkdtemp())
    p = d / name
    p.write_bytes(b"\x7fELF" + b"\x00" * max(0, size - 4))
    return p


@pytest.fixture
def mgr(monkeypatch):
    # never let a test write the real config.json
    monkeypatch.setattr(pm, "save_config", lambda cfg, path: None)
    pm.CFG["payloads"]["autoload_elf"] = ""
    yield PayloadManager(Path(tempfile.mkdtemp()), log=None)
    pm.CFG["payloads"]["autoload_elf"] = ""


class TestTask25_RegisterUploaded:
    def test_valid_elf(self, mgr):
        assert mgr.register_uploaded(_elf()) is not None

    def test_not_elf(self, mgr):
        tmp = Path(tempfile.mkdtemp()) / "x.elf"
        tmp.write_bytes(b"NOT_ELF")
        with pytest.raises(PayloadError) as exc_info:
            mgr.register_uploaded(tmp)
        assert "invalid elf magic" in str(exc_info.value).lower()

    def test_over_max_size(self, mgr):
            with pytest.raises(PayloadError) as exc_info:
                mgr.register_uploaded(_elf("x.elf", 65 * 1024 * 1024))
            assert "exceeds size limit" in str(exc_info.value).lower()

    def test_path_traversal(self, mgr):
        with pytest.raises(PayloadError) as exc_info:
            mgr.register_uploaded(_elf(), name="sub/evil.elf")
        assert "filename rejected" in str(exc_info.value).lower()


class TestTask26_Sanitize:
    def test_valid_name(self, mgr):
        assert mgr.register_uploaded(_elf()) is not None

    def test_leading_dots(self, mgr):
        with pytest.raises(PayloadError):
            mgr.register_uploaded(_elf(), name="../evil.elf")

    def test_double_dot(self, mgr):
        with pytest.raises(PayloadError):
            mgr.register_uploaded(_elf(), name="a/../b.elf")

    def test_dir_component(self, mgr):
        with pytest.raises(PayloadError):
            mgr.register_uploaded(_elf(), name="sub/evil.elf")


class TestTask27_SizeCap:
    def test_over_max_size(self, mgr):
        with pytest.raises(PayloadError):
            mgr.register_uploaded(_elf("x.elf", 65 * 1024 * 1024))

    def test_exactly_max(self, mgr):
        assert mgr.register_uploaded(_elf("x.elf", 64 * 1024 * 1024)) is not None

    def test_under_max(self, mgr):
        assert mgr.register_uploaded(_elf("x.elf", 4096)) is not None


class TestTask28_Autoload:
    def test_default_none(self, mgr):
        assert mgr.get_autoload() is None

    def test_set_and_get(self, mgr):
        mgr.set_autoload("MyInstaller.elf")
        assert mgr.get_autoload() == "MyInstaller.elf"

    def test_roundtrip(self, mgr):
        mgr.set_autoload("Test.elf")
        assert mgr.get_autoload() == "Test.elf"


class TestTask29_AutoloadSelection:
    def test_unset_falls_back_to_glob(self, mgr):
        (mgr.www / "foo-installer.elf").write_bytes(b"\x7fELF")
        assert mgr.get_autoload_selection() == "foo-installer.elf"

    def test_set_takes_precedence(self, mgr):
        mgr.set_autoload("custom.elf")
        (mgr.www / "foo-installer.elf").write_bytes(b"\x7fELF")
        assert mgr.get_autoload_selection() == "custom.elf"

    def test_none_when_no_match(self, mgr):
        assert mgr.get_autoload_selection() is None


class TestTask30_Verify:
    def test_matches(self, mgr):
        mgr.register_uploaded(_elf("test.elf"))
        assert mgr.verify("test.elf") is True

    def test_unregistered_false(self, mgr):
        (mgr.www / "test.elf").write_bytes(b"ELF")
        assert mgr.verify("test.elf") is False

    def test_missing(self, mgr):
        assert mgr.verify("missing.elf") is False

    def test_replaced(self, mgr):
        mgr.register_uploaded(_elf("test.elf"))
        (mgr.www / "test.elf").write_bytes(b"DIFFERENT")
        assert mgr.verify("test.elf") is False
