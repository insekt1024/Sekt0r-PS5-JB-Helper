"""Tests for ps5_jb_helper.dependency_updater — offline, monkeypatched network."""
import json
from pathlib import Path

import pytest

import ps5_jb_helper.dependency_updater as du
from ps5_jb_helper.dependency_updater import (
    check_all_deps,
    bump_requirements,
    bump_pyproject,
    resolve_github_pin_changes,
    apply_github_pin_changes,
    DepChange,
    UpdateReport,
)


# --------------------------------------------------------------------------- #
# PyPI resolution (monkeypatched)
# --------------------------------------------------------------------------- #
def test_resolve_pypi_latest(monkeypatch):
    monkeypatch.setattr(
        du,
        "_http_get_json",
        lambda url, timeout=30: {"info": {"version": "2.0.1"}},
    )
    assert du.resolve_pypi_latest("pooch") == "2.0.1"


def test_resolve_github_latest(monkeypatch):
    monkeypatch.setattr(
        du,
        "resolve_latest_release",
        lambda repo: {"tag_name": "v1.2.3"},
    )
    assert du.resolve_github_latest("owner/repo") == "v1.2.3"


# --------------------------------------------------------------------------- #
# bump_requirements
# --------------------------------------------------------------------------- #
def test_bump_requirements_bumps_ge_only(tmp_path, monkeypatch):
    req = tmp_path / "requirements.txt"
    req.write_text(
        "pooch>=1.9\ncryptography>=42\nPySide6>=6.7\nrequests>=2.0\n",
        encoding="utf-8",
    )

    def fake_pypi(pkg):
        return {"pooch": "1.9.1", "cryptography": "43.0", "pyside6": "6.8.0"}.get(pkg, "1.0")

    monkeypatch.setattr(du, "resolve_pypi_latest", fake_pypi)

    changes = bump_requirements(req, apply=False)

    assert {c.source: c.latest for c in changes} == {
        "pypi:pooch": "1.9.1",
        "pypi:cryptography": "43.0",
        "pypi:pyside6": "6.8.0",
    }
    # requests untouched (not tracked)
    text = req.read_text(encoding="utf-8")
    assert "requests>=2.0" in text
    # file not written when apply=False
    assert req.read_text(encoding="utf-8") == (
        "pooch>=1.9\ncryptography>=42\nPySide6>=6.7\nrequests>=2.0\n"
    )


def test_bump_requirements_applies(tmp_path, monkeypatch):
    req = tmp_path / "requirements.txt"
    req.write_text("pooch>=1.9\n", encoding="utf-8")
    monkeypatch.setattr(du, "resolve_pypi_latest", lambda pkg: "2.0.0")

    bump_requirements(req, apply=True)

    assert req.read_text(encoding="utf-8") == "pooch>=2.0.0\n"


def test_bump_requirements_leaves_pinned_alone(tmp_path, monkeypatch):
    req = tmp_path / "requirements.txt"
    req.write_text("pooch==1.9\nPySide6~=6.7\n", encoding="utf-8")
    monkeypatch.setattr(du, "resolve_pypi_latest", lambda pkg: "9.9.9")

    changes = bump_requirements(req, apply=False)
    assert changes == []  # == and ~= are not bumped


# --------------------------------------------------------------------------- #
# bump_pyproject
# --------------------------------------------------------------------------- #
def test_bump_pyproject_bumps_ge_only(tmp_path, monkeypatch):
    pyp = tmp_path / "pyproject.toml"
    pyp.write_text(
        'dependencies = [\n    "pooch>=1.9",\n    "cryptography>=42",\n    "requests>=2.0"\n]\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(
        du, "resolve_pypi_latest", lambda pkg: {"pooch": "2.0.0", "cryptography": "42"}.get(pkg, "1.0")
    )

    changes = bump_pyproject(pyp, apply=False)
    assert {c.source: c.latest for c in changes} == {"pypi:pooch": "2.0.0"}
    assert {c.source for c in changes} == {"pypi:pooch"}
    # not written when apply=False
    assert 'pooch>=1.9' in pyp.read_text(encoding="utf-8")
    assert 'requests>=2.0' in pyp.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# resolve_github_pin_changes
# --------------------------------------------------------------------------- #
def _base_config():
    return json.loads(json.dumps({
        "upstream": {
            "exploit_repo": "itsPLK/ps5-webkit-autoloader",
            "exploit_ref": "v0.8.4",
            "host_asset_url": "https://github.com/itsPLK/ps5-webkit-autoloader/releases/download/v0.8.4/host.py",
            "host_asset_sha256": "0" * 64,
            "ftpsrv_url": "https://github.com/ps5-payload-dev/ftpsrv/releases/download/v0.21.1/ftpsrv-ps5.elf",
            "ftpsrv_sha256": "0" * 64,
            "ftpsrv": "v0.21.1",
        },
        "auto_update": {
            "enabled": True,
            "repos": {
                "webkit_autoloader": "itsPLK/ps5-webkit-autoloader",
                "ftpsrv": "ps5-payload-dev/ftpsrv",
            },
        },
        "console": {
            "selected": "ps5",
            "ps4": {
                "host_repo": "JTekLtd/PS4-Offine-Host",
                "host_ref": "845ede068fb16236f2935a1f78897b1b2e450272",
                "host_sha256": "3f0c93284d4915c5aeaa5ac661869da12b1c57efb387958bb6b9a5200a6b72c7",
                "host_zip_url": "https://codeload.github.com/JTekLtd/PS4-Offine-Host/zip/abc",
            },
        },
    }))


def test_github_pins_no_change_when_equal(monkeypatch):
    cfg = _base_config()

    def fake_latest(repo):
        return {"itsPLK/ps5-webkit-autoloader": "v0.8.4",
                "ps5-payload-dev/ftpsrv": "v0.21.1",
                "JTekLtd/PS4-Offine-Host": "845ede068fb16236f2935a1f78897b1b2e450272"}[repo]

    monkeypatch.setattr(du, "resolve_github_latest", fake_latest)
    monkeypatch.setattr(du, "resolve_latest_release", lambda repo: {"assets": []})
    monkeypatch.setattr(du, "_download_asset_sha256", lambda url: "a" * 64)

    changes = resolve_github_pin_changes(cfg)
    assert all(not c.changed for c in changes)


def test_github_pins_detect_update(monkeypatch):
    cfg = _base_config()

    def fake_latest(repo):
        return {"itsPLK/ps5-webkit-autoloader": "v0.9.0",
                "ps5-payload-dev/ftpsrv": "v0.22.0",
                "JTekLtd/PS4-Offine-Host": "deadbeef"}[repo]

    monkeypatch.setattr(du, "resolve_github_latest", fake_latest)
    monkeypatch.setattr(du, "resolve_latest_release", lambda repo: {"assets": []})

    changes = resolve_github_pin_changes(cfg)
    changed = [c for c in changes if c.changed]
    sources = {c.source for c in changed}
    assert "github:itsPLK/ps5-webkit-autoloader" in sources
    assert "github:ps5-payload-dev/ftpsrv" in sources
    assert "github:JTekLtd/PS4-Offine-Host" in sources


# --------------------------------------------------------------------------- #
# apply_github_pin_changes
# --------------------------------------------------------------------------- #
def test_apply_github_pin_changes_writes_fields(monkeypatch):
    cfg = _base_config()
    changes = [
        DepChange(source="github:x", current="v0.8.4", latest="v0.9.0",
                  field="upstream.exploit_ref"),
        DepChange(source="github:x", current="0"*64, latest="abc",
                  field="upstream.host_asset_sha256", sha256="abc"),
        DepChange(source="github:x", current="v0.21.1", latest="v0.22.0",
                  field="upstream.ftpsrv"),
        DepChange(source="github:x", current="0"*64, latest="def",
                  field="upstream.ftpsrv_sha256", sha256="def"),
        DepChange(source="github:x", current="oldref", latest="newref",
                  field="console.ps4.host_ref"),
    ]
    new_cfg = apply_github_pin_changes(cfg, changes)
    assert new_cfg["upstream"]["exploit_ref"] == "v0.9.0"
    assert new_cfg["upstream"]["host_asset_sha256"] == "abc"
    assert new_cfg["upstream"]["ftpsrv"] == "v0.22.0"
    assert new_cfg["upstream"]["ftpsrv_sha256"] == "def"
    assert new_cfg["console"]["ps4"]["host_ref"] == "newref"


# --------------------------------------------------------------------------- #
# check_all_deps — combined entry point
# --------------------------------------------------------------------------- #
def test_check_all_deps_report_shape(monkeypatch, tmp_path):
    monkeypatch.setattr(du, "resolve_pypi_latest", lambda pkg: "9.9.9")
    monkeypatch.setattr(du, "resolve_github_latest", lambda repo: "v9.9.9")
    monkeypatch.setattr(du, "resolve_latest_release", lambda repo: {"assets": []})
    monkeypatch.setattr(du, "_download_asset_sha256", lambda url: "a" * 64)

    cfg = _base_config()
    report = check_all_deps(config=cfg, apply=False)

    assert isinstance(report, UpdateReport)
    assert report.applied is False
    assert isinstance(report.has_updates, bool)


def test_check_all_deps_apply_writes_config(tmp_path, monkeypatch):
    cfg = _base_config()
    cfg["auto_update"]["apply"] = True
    monkeypatch.setattr(du, "resolve_pypi_latest", lambda pkg: "9.9.9")
    monkeypatch.setattr(du, "resolve_github_latest", lambda repo: "v9.9.9")
    monkeypatch.setattr(du, "resolve_latest_release", lambda repo: {"assets": []})
    monkeypatch.setattr(du, "_download_asset_sha256", lambda url: "a" * 64)
    monkeypatch.setattr(du, "CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr(du, "save_config", lambda cfg, path: Path(path).write_text(
        json.dumps(cfg), encoding="utf-8") or True)

    cfg_path = tmp_path / "config.json"
    Path(cfg_path).write_text(json.dumps(cfg), encoding="utf-8")

    report = check_all_deps(config=cfg, apply=True)
    assert report.applied is True
