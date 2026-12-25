"""Dependency auto-update: find latest versions of deps and use them automatically.

Resolves the latest available version for:

- Python dependencies (PyPI): ``pooch``, ``cryptography``, ``PySide6`` — queried
  from ``https://pypi.org/pypi/{pkg}/json`` and written back into
  ``requirements.txt`` / ``pyproject.toml`` as ``>=<latest>``.
- GitHub upstream pins (config.json): exploit host, ftpsrv, PS4 host — queried
  from ``https://api.github.com/repos/{repo}/releases/latest`` and written back
  into ``config.json`` with fresh SHA-256 digests.

Nothing is written unless ``auto_update.apply`` is ``true`` in config.json
(opt-in). Without it, the module only reports what *would* change.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ps5_jb_helper.download import DownloadError, find_asset, resolve_latest_release
from ps5_jb_helper.config import CFG, DEFAULT_CONFIG, save_config, CONFIG_FILE

PYPI_API = "https://pypi.org/pypi"

TRACKED_PY_DEPS = {d.lower() for d in ["pooch", "cryptography", "PySide6"]}

AUTO_UPDATE_REPOS = ["webkit_autoloader", "ftpsrv"]


@dataclass
class DepChange:
    """One proposed dependency change."""

    source: str
    current: str
    latest: str
    field: str = ""
    sha256: str = ""

    @property
    def changed(self) -> bool:
        return self.current != self.latest


def _http_get_json(url: str, timeout: int = 30) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "ps5-jb-helper/2.3.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception as e:
        raise DownloadError(f"failed to fetch {url}: {e}") from e


def resolve_pypi_latest(package: str) -> str:
    data = _http_get_json(f"{PYPI_API}/{package}/json")
    return str(data["info"]["version"])


def resolve_github_latest(repo: str) -> str:
    release = resolve_latest_release(repo)
    return str(release.get("tag_name", ""))


def _download_asset_sha256(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "ps5-jb-helper/2.3.0"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=60) as r:
        for chunk in iter(lambda: r.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# PyPI dependency resolution (requirements.txt + pyproject.toml)
# --------------------------------------------------------------------------- #

def _dep_name(line: str) -> Optional[str]:
    m = re.match(r"\s*[\"']?([A-Za-z0-9_.\-]+)", line)
    return m.group(1).lower() if m else None


def _bump_line(line: str, latest: str) -> str:
    """Bump ``pkg>=X.Y`` to ``pkg>=latest``; leave ==/~=/!=/>/< alone.

    Preserves surrounding quotes, leading whitespace and trailing punctuation
    (e.g. a trailing comma in TOML arrays).
    """
    m = re.match(
        r"^(\s*[\"']?)([A-Za-z0-9_.\-]+)([\"']?)\s*(>=)\s*([\"']?)([^\"'\s;,]+)([\"']?)(.*)$",
        line,
    )
    if not m:
        return line
    return (
        f"{m.group(1)}{m.group(2)}>={latest}{m.group(7)}{m.group(8)}"
    )


def bump_requirements(requirements_path: Path, apply: bool = False) -> list[DepChange]:
    text = requirements_path.read_text(encoding="utf-8")
    changes: list[DepChange] = []
    new_lines: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            new_lines.append(line)
            continue
        name = _dep_name(stripped)
        if name not in TRACKED_PY_DEPS:
            new_lines.append(line)
            continue
        try:
            latest = resolve_pypi_latest(name)
        except DownloadError:
            new_lines.append(line)
            continue
        body = stripped.rstrip(",").strip("\"'")
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(>=)\s*([^\s;]+)", body)
        if not m:
            new_lines.append(line)
            continue
        current_ver = m.group(3)
        if current_ver == latest:
            new_lines.append(line)
            continue
        changes.append(
            DepChange(
                source=f"pypi:{name}",
                current=current_ver,
                latest=latest,
                field=str(requirements_path),
            )
        )
        new_lines.append(_bump_line(stripped, latest))

    if apply and changes:
        requirements_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    return changes


def bump_pyproject(pyproject_path: Path, apply: bool = False) -> list[DepChange]:
    text = pyproject_path.read_text(encoding="utf-8")
    changes: list[DepChange] = []
    new_lines: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            new_lines.append(line)
            continue
        name = _dep_name(stripped)
        if name not in TRACKED_PY_DEPS:
            new_lines.append(line)
            continue
        try:
            latest = resolve_pypi_latest(name)
        except DownloadError:
            new_lines.append(line)
            continue
        body = stripped.rstrip(",").strip("\"'")
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(>=)\s*([^\s;]+)", body)
        if not m:
            new_lines.append(line)
            continue
        current_ver = m.group(3)
        if current_ver == latest:
            new_lines.append(line)
            continue
        changes.append(
            DepChange(
                source=f"pypi:{name}",
                current=current_ver,
                latest=latest,
                field=str(pyproject_path),
            )
        )
        new_lines.append(_bump_line(stripped, latest))

    if apply and changes:
        pyproject_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    return changes


# --------------------------------------------------------------------------- #
# GitHub upstream pin resolution + apply
# --------------------------------------------------------------------------- #

def _asset_for_release(release: dict, name_contains: str) -> Optional[dict]:
    for a in release.get("assets", []):
        if name_contains in a.get("name", ""):
            return a
    return None


def resolve_github_pin_changes(config: dict) -> list[DepChange]:
    changes: list[DepChange] = []
    up = config.get("upstream", {})
    au = config.get("auto_update", {}) or {}
    repos = au.get("repos", {})

    # --- webkit_autoloader ---
    repo = repos.get("webkit_autoloader") or up.get("exploit_repo", "")
    if repo:
        pinned = up.get("exploit_ref", "")
        try:
            latest_tag = resolve_github_latest(repo)
        except DownloadError:
            latest_tag = ""
        if latest_tag and latest_tag != pinned:
            changes.append(
                DepChange(
                    source=f"github:{repo}",
                    current=pinned,
                    latest=latest_tag,
                    field="upstream.exploit_ref",
                )
            )
        try:
            release = resolve_latest_release(repo)
            asset = _asset_for_release(release, "host") or find_asset(release, "host", ".py")
            if asset:
                url = asset.get("browser_download_url", "")
                pinned_url = up.get("host_asset_url", "")
                if url and url != pinned_url:
                    changes.append(
                        DepChange(
                            source=f"github:{repo}",
                            current=pinned_url,
                            latest=url,
                            field="upstream.host_asset_url",
                        )
                    )
                    try:
                        sha = _download_asset_sha256(url)
                    except DownloadError:
                        sha = ""
                    if sha:
                        changes.append(
                            DepChange(
                                source=f"github:{repo}",
                                current=up.get("host_asset_sha256", ""),
                                latest=sha,
                                field="upstream.host_asset_sha256",
                                sha256=sha,
                            )
                        )
        except DownloadError:
            pass

    # --- ftpsrv ---
    repo = repos.get("ftpsrv") or "ps5-payload-dev/ftpsrv"
    if repo:
        pinned_tag = up.get("ftpsrv", "pinned")
        try:
            latest_tag = resolve_github_latest(repo)
        except DownloadError:
            latest_tag = ""
        if latest_tag and latest_tag != pinned_tag:
            changes.append(
                DepChange(
                    source=f"github:{repo}",
                    current=pinned_tag,
                    latest=latest_tag,
                    field="upstream.ftpsrv",
                )
            )
        try:
            release = resolve_latest_release(repo)
            asset = next(
                (a for a in release.get("assets", []) if a.get("name") == "ftpsrv-ps5.elf"),
                next(
                    (a for a in release.get("assets", []) if a.get("name") == "ftpsrv-ps5-install.elf"),
                    None,
                ),
            )
            if asset:
                url = asset.get("browser_download_url", "")
                pinned_url = up.get("ftpsrv_url", "")
                if url and url != pinned_url:
                    changes.append(
                        DepChange(
                            source=f"github:{repo}",
                            current=pinned_url,
                            latest=url,
                            field="upstream.ftpsrv_url",
                        )
                    )
                    try:
                        sha = _download_asset_sha256(url)
                    except DownloadError:
                        sha = ""
                    if sha:
                        changes.append(
                            DepChange(
                                source=f"github:{repo}",
                                current=up.get("ftpsrv_sha256", ""),
                                latest=sha,
                                field="upstream.ftpsrv_sha256",
                                sha256=sha,
                            )
                        )
        except DownloadError:
            pass

    # --- PS4 host ---
    p4 = config.get("console", {}).get("ps4", {})
    if p4.get("host_repo"):
        repo = p4["host_repo"]
        pinned = p4.get("host_ref", "")
        try:
            latest_tag = resolve_github_latest(repo)
        except DownloadError:
            latest_tag = ""
        if latest_tag and latest_tag != pinned:
            changes.append(
                DepChange(
                    source=f"github:{repo}",
                    current=pinned,
                    latest=latest_tag,
                    field="console.ps4.host_ref",
                )
            )

    return changes


def apply_github_pin_changes(config: dict, changes: list[DepChange]) -> dict:
    cfg = json.loads(json.dumps(config))  # deep copy
    for ch in changes:
        if not ch.changed or not ch.field:
            continue
        parts = ch.field.split(".")
        target = cfg
        for p in parts[:-1]:
            target = target.setdefault(p, {})
        last = parts[-1]
        if last in ("host_asset_sha256", "ftpsrv_sha256") and ch.sha256:
            target[last] = ch.sha256
        else:
            target[last] = ch.latest
    return cfg


# --------------------------------------------------------------------------- #
# Combined entry point
# --------------------------------------------------------------------------- #

@dataclass
class UpdateReport:
    py_deps: list[DepChange] = field(default_factory=list)
    github_pins: list[DepChange] = field(default_factory=list)
    applied: bool = False

    @property
    def changes(self) -> list[DepChange]:
        return self.py_deps + self.github_pins

    @property
    def has_updates(self) -> bool:
        return any(c.changed for c in self.changes)


def check_all_deps(config: Optional[dict] = None, apply: bool = False) -> UpdateReport:
    """Check Python deps + GitHub pins for updates.

    When ``apply`` is True and ``config["auto_update"]["apply"]`` is True,
    writes updated pins into requirements.txt, pyproject.toml, and config.json.
    """
    config = config or CFG
    au = config.get("auto_update", {}) or {}
    do_apply = bool(apply) and bool(au.get("apply"))

    base = Path(__file__).resolve().parent.parent.parent  # repo root
    req_path = base / "requirements.txt"
    pyp_path = base / "pyproject.toml"

    report = UpdateReport(applied=do_apply)

    if req_path.is_file():
        report.py_deps.extend(bump_requirements(req_path, apply=do_apply))
    if pyp_path.is_file():
        report.py_deps.extend(bump_pyproject(pyp_path, apply=do_apply))

    report.github_pins = resolve_github_pin_changes(config)

    if do_apply and report.github_pins:
        new_cfg = apply_github_pin_changes(config, report.github_pins)
        save_config(new_cfg, CONFIG_FILE)

    return report
