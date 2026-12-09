"""Payload management for the PS5 Jailbreak Helper.

A small, file-manager-style layer over the PS5 jailbreak payload set. It gives
you named *payload lists* (e.g. ``hen``, ``full``, ``lite``) and a scan/install/
verify view of what is actually on disk, so payloads can be added to lists,
installed, hash-verified, and removed again.

All downloads go through `pooch`_ (hash-verified, retryable, cached) instead of
a hand-rolled ``urllib`` loop.

.. _pooch: https://github.com/tsheo/pooch

"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, MutableMapping, Optional

import pooch

from ps5_jb_helper.config import CFG, CONFIG_FILE, save_config
from ps5_jb_helper.utils import format_bytes

__all__ = [
    "Payload",
    "PayloadList",
    "PayloadManager",
    "PayloadError",
    "PayloadDownloadError",
    "PayloadHashError",
]


def sha256_of(path: Path) -> Optional[str]:
    """SHA-256 of a file, or None when it cannot be read."""
    try:
        return hashlib.sha256(Path(path).resolve().read_bytes()).hexdigest()
    except OSError:
        return None


logger = logging.getLogger("ps5_jb_helper.payloads")

PAYLOAD_DIRNAME = "payloads"
MANIFEST_NAME = "payload_lists.json"
DIGEST_NAME = ".payload-digests.json"

_INSTALLER_GLOB = "*-installer*.elf"


class PayloadError(Exception):
    """Base error for the payload manager."""


class PayloadDownloadError(PayloadError):
    """A payload could not be downloaded (network, HTTP, retries)."""


class PayloadHashError(PayloadError):
    """SHA-256 mismatch for a downloaded payload."""


def sanitize_name(name: str) -> Optional[str]:
    """Return a safe basename, or None when the name is suspicious.

    Rejects directory components, leading dots, and anything but a plain
    ``.elf`` filename (the only payload shape we serve).
    """
    if not name or name != os.path.basename(name) or name in (".", ".."):
        return None
    if name.startswith(".") or not name.endswith(".elf"):
        return None
    return name


# --------------------------------------------------------------------------- #
# models
# --------------------------------------------------------------------------- #
@dataclass
class Payload:
    """One payload file known to the manager."""

    name: str
    url: str
    sha256: Optional[str] = None
    group: str = "optional"
    active: bool = False
    size: int = 0
    www_root: Optional[Path] = None

    @property
    def dest(self) -> Path:
        return (Path(self.www_root or Path(CFG.get("www_root", "."))) / PAYLOAD_DIRNAME / self.name)

    def hash_of(self) -> Optional[str]:
        try:
            return hashlib.sha256(self.dest.resolve().read_bytes()).hexdigest()
        except OSError:
            return None

    def verified(self) -> bool:
        h = self.hash_of()
        if h is None or not self.sha256:
            return False
        return h.lower() == self.sha256.lower()


@dataclass
class PayloadList:
    """A named collection of payload names."""

    name: str
    payloads: List[str] = field(default_factory=list)

    def members(self, manager: "PayloadManager") -> List[Payload]:
        return [p for p in (manager.get(p) for p in self.payloads) if p is not None]

    def add(self, name: str) -> None:
        if name not in self.payloads:
            self.payloads.append(name)

    def remove(self, name: str) -> None:
        self.payloads = [p for p in self.payloads if p != name]


# --------------------------------------------------------------------------- #
# download helper (pooch)
# --------------------------------------------------------------------------- #
def download_pooch(url: str, dest: Path, sha256: Optional[str], max_retries: int, retry_delay: float) -> Path:
    """Download *url* -> *dest* through pooch, verifying *sha256*."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".pooch-part")

    last_error: Optional[Exception] = None
    for attempt in range(1, max_retries + 1):
        try:
            pooch.retrieve(
                url,
                known_hash=sha256,
                fname=dest.name,
                path=dest.parent,
                processor=None,
                downloader=None,
                progressbar=False,
            )
            if tmp.exists():
                tmp.replace(dest)
            return dest
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            if attempt < max_retries:
                import time

                time.sleep(retry_delay * attempt + 0.25)
            else:
                if tmp.exists():
                    tmp.unlink(missing_ok=True)
                raise PayloadDownloadError(f"download failed for {url}: {exc}") from exc

    raise PayloadDownloadError(f"download failed: {last_error}")


# --------------------------------------------------------------------------- #
# manager
# --------------------------------------------------------------------------- #
class PayloadManager:
    """Manages the mounted PS5 payload set on disk."""

    def __init__(self, www_root: Path, log: Optional[logging.Logger] = None):
        self.www = Path(www_root)
        self.dest_dir = self.www / PAYLOAD_DIRNAME
        self._lists_path = self.www / MANIFEST_NAME
        self.log = log or logging.getLogger("ps5_jb_helper")
        self._autoload: Optional[str] = CFG["payloads"].get("autoload_elf") or None
        self._digests_path = self.www / DIGEST_NAME
        self._known_hashes: MutableMapping[str, str] = self._load_digests()

    # -- digests ------------------------------------------------------------ #
    def _load_digests(self) -> MutableMapping[str, str]:
        """SHA-256 map recorded at upload time (None-safe on a fresh www root)."""
        try:
            data = json.loads(self._digests_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return {}
        return {k: v for k, v in data.items() if isinstance(v, str)}

    def _save_digests(self) -> None:
        tmp = self._digests_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._known_hashes, indent=2), encoding="utf-8")
        tmp.replace(self._digests_path)

    # -- registry ----------------------------------------------------------- #
    def _registry(self) -> MutableMapping[str, dict]:
        return CFG["payloads"].get("registry", {})

    # -- upload (WebKit autoloader serves the installer elf at www root) ---- #
    def register_uploaded(self, src: Path, name: Optional[str] = None) -> str:
        """Validate an uploaded ELF and install it at the www root.

        Checks the sanitized filename, ELF magic bytes, and the
        ``payloads.max_upload_mb`` cap; stores it atomically at
        ``www/<name>`` and records its digest for :meth:`verify`.
        Raises ``PayloadError`` on any violation.
        """
        clean = sanitize_name(name or os.path.basename(str(src)))
        if clean is None:
            raise PayloadError(f"filename rejected: {name or src!r}")

        size = Path(src).stat().st_size
        max_bytes = CFG["payloads"]["max_upload_mb"] * 1024 * 1024
        if size > max_bytes:
            raise PayloadError(f"payload exceeds size limit of {CFG['payloads']['max_upload_mb']} MB")
        if Path(src).read_bytes()[:4] != b"\x7fELF":
            raise PayloadError("invalid ELF magic bytes (not a PS5 payload)")

        self.www.mkdir(parents=True, exist_ok=True)
        dest = self.www / clean
        tmp = dest.with_name(dest.name + ".upload-part")
        tmp.write_bytes(Path(src).read_bytes())
        tmp.replace(dest)
        self._known_hashes[clean] = sha256_of(dest) or ""
        self._save_digests()
        self.log.info("Registered uploaded payload %r", clean)
        return clean

    # -- autoload attribute --------------------------------------------------- #
    def set_autoload(self, name: str) -> None:
        clean = sanitize_name(name) if name else ""
        self._autoload = clean or None
        CFG["payloads"]["autoload_elf"] = self._autoload or ""
        save_config(CFG, CONFIG_FILE)

    def get_autoload(self) -> Optional[str]:
        return self._autoload

    def get_autoload_selection(self) -> Optional[str]:
        """Autoload target: explicit choice, else the unique installer glob hit."""
        if self._autoload:
            return self._autoload
        matches = sorted(self.www.glob(_INSTALLER_GLOB)) if self.www.is_dir() else []
        return matches[0].name if matches else None

    def verify(self, name: str) -> bool:
        """True when *name* still matches the digest recorded at install time."""
        expected = self._known_hashes.get(name)
        if expected is None:
            return False
        current = sha256_of(self.www / name)
        return current is not None and current == expected

    # -- file manager -------------------------------------------------------- #
    def list_payloads(self) -> List[Payload]:
        if not self.dest_dir.is_dir():
            return []
        out: List[Payload] = []
        for p in sorted(self.dest_dir.iterdir()):
            if not p.is_file():
                continue
            out.append(
                Payload(
                    name=p.name,
                    url="",
                    sha256=sha256_of(p),
                    group="installed",
                    active=p.name in self._registry(),
                    size=p.stat().st_size,
                )
            )
        return out

    def get(self, name: str) -> Optional[Payload]:
        p = self.dest_dir / name
        if not p.is_file():
            return None
        return Payload(
            name=name,
            url="",
            sha256=sha256_of(p),
            group="installed",
            active=name in self._registry(),
            size=p.stat().st_size,
        )

    def exists(self, name: str) -> bool:
        return (self.dest_dir / name).is_file()

    # -- payload lists ------------------------------------------------------ --#
    def load_lists(self) -> List[PayloadList]:
        if self._lists_path.is_file():
            try:
                data = json.loads(self._lists_path.read_text(encoding="utf-8"))
                return [PayloadList(name=k, payloads=v) for k, v in data.items()]
            except (ValueError, OSError) as exc:
                self.log.warning("Could not read payload lists manifest: %s", exc)
        return [PayloadList("hen", []), PayloadList("full", [])]

    def save_lists(self, lists: Iterable[PayloadList]) -> None:
        data = {l.name: list(l.payloads) for l in lists}
        self._lists_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def active_list(self, name: str) -> Optional[PayloadList]:
        for l in self.load_lists():
            if l.name == name:
                return l
        return None

    # -- install ------------------------------------------------------------ --#
    def ensure(self, names=None, progress=None) -> List[str]:
        """Download every payload that is missing from disk.

        ``names`` limits the set to install (active payload lists if omitted).
        Returns the list of successfully installed payloads.
        """
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        to_download = set(names) if names is not None else {p for l in self.load_lists() for p in l.payloads}
        installed: List[str] = []
        for name in sorted(to_download):
            if self.exists(name):
                continue
            meta = self._registry().get(name)
            if not meta or not meta.get("url"):
                self.log.warning("No URL registered for payload %r", name)
                continue
            payload = Payload(
                name=name,
                url=meta["url"],
                sha256=meta.get("sha256"),
                group=meta.get("group", "optional"),
                size=meta.get("size", 0),
                www_root=self.www,
            )
            download_pooch(
                payload.url,
                payload.dest,
                payload.sha256,
                CFG["download"]["max_retries"],
                CFG["download"]["retry_delay"],
            )
            self.log.info("Installed payload %r", name)
            installed.append(name)
        return installed

    # -- remove ------------------------------------------------------------- --#
    def remove(self, name: str) -> bool:
        """Delete a payload from the payloads dir or the www root."""
        clean = sanitize_name(name) or name
        for p in (self.dest_dir / clean, self.www / clean):
            if p.is_file():
                p.unlink()
                break
        else:
            return False
        self._known_hashes.pop(clean, None)
        self._save_digests()
        reg = self._registry()
        reg.pop(clean, None)
        self.save_lists(self.load_lists())
        if self._autoload == clean:
            self.set_autoload("")
        return True
