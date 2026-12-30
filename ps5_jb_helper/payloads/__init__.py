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
    "PS5_METHODS",
    "PS4_METHODS",
    "resolve_method_payload",
    "QUEUE_NAME",
    "AUTOLOAD_TXT",
    "PAYLOADS_TXT",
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
QUEUE_NAME = "payloads_queue.json"
AUTOLOAD_TXT = "autoload.txt"
PAYLOADS_TXT = "payloads.txt"

_INSTALLER_GLOB = "*-installer*.elf"

# PS5 jailbreak system methods (payloads.method config key). The payload path
# is resolved inside the staged serve tree; None = the installer .elf glob.
PS5_METHODS = {
    "webkit_autoloader": {"label": "webkit_autoloader", "glob": "*-installer*.elf"},
    "elfldr": {"label": "elfldr", "glob": "shared/elfldr*.elf"},
    "ftpsrv": {"label": "ftpsrv", "path": "payloads/ftpsrv-ps5.elf"},
    "elnino": {"label": "elnino", "glob": "elfldr*.elf"},
}

# PS4 system methods. GoldHEN is the stable Wobkot-derived PS4 payload.
PS4_METHODS = {
    "goldhen": {"label": "GoldHEN", "glob": "**/goldhen*.bin"},
    "ps4debug": {"label": "PS4debug", "glob": "**/ps4debug*.bin"},
    "stabled_exploit": {"label": "Stable Exploit 13.xx", "glob": "**/*stable*13*.bin"},
}


def _resolve_method_payload_for_methods(root: Path, methods: dict, method: str) -> Optional[str]:
    """Resolve a payload path for one method spec dict."""
    spec = methods.get(method)
    if not spec:
        return None
    if spec.get("path"):
        return spec["path"] if (root / spec["path"]).is_file() else None
    hits = sorted(root.glob(spec["glob"])) if root.is_dir() else []
    return hits[0].relative_to(root).as_posix() if hits else None


def resolve_method_payload(www_root: Path, method: str, console: str = "ps5") -> Optional[str]:
    """Filename of the payload a console method should boot, or None.

    ``console`` selects which method table to use: ``ps5`` uses ``PS5_METHODS``,
    ``ps4`` uses ``PS4_METHODS``.
    """
    methods = PS4_METHODS if console == "ps4" else PS5_METHODS
    return _resolve_method_payload_for_methods(Path(www_root), methods, method)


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
        self.queue_add(clean)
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

    # -- payload queue + autoload.txt / payloads.txt generation -------------- #
    def queue_load(self) -> List[dict]:
        """Ordered queue entries [{"name", "enabled"}]; seeds from disk on first use."""
        entries: List[dict] = []
        path = self.www / QUEUE_NAME
        if path.is_file():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                for item in raw:
                    if isinstance(item, dict) and sanitize_name(str(item.get("name", ""))):
                        entries.append({"name": item["name"], "enabled": bool(item.get("enabled", True))})
            except (ValueError, OSError) as exc:
                self.log.warning("Could not read payload queue: %s", exc)
        else:
            entries = self._seed_queue()
        return entries

    def _seed_queue(self) -> List[dict]:
        """Default queue: installer first, then every other served .elf, disabled."""
        names = sorted(p.name for p in self.www.glob("*.elf") if p.is_file()) if self.www.is_dir() else []
        installer = next((n for n in names if "installer" in n.lower()), None)
        ordered = ([installer] if installer else []) + [n for n in names if n != installer]
        autoload = self._autoload if self._autoload in names else None
        return [{"name": n, "enabled": (n == (autoload or installer))} for n in ordered]

    def queue_save(self, entries: List[dict]) -> None:
        clean = []
        for e in entries:
            name = sanitize_name(str(e.get("name", "")))
            if name:
                clean.append({"name": name, "enabled": bool(e.get("enabled", True))})
        self.queue_write_txt(clean)

    def queue_write_txt(self, entries: Optional[List[dict]] = None) -> List[Path]:
        """Persist the queue and regenerate autoload.txt (enabled, in order)
        + payloads.txt (all)."""
        if entries is None:
            entries = self.queue_load()
        self.www.mkdir(parents=True, exist_ok=True)
        tmp = (self.www / QUEUE_NAME).with_suffix(".json.tmp")
        tmp.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        tmp.replace(self.www / QUEUE_NAME)
        enabled = [e["name"] for e in entries if e.get("enabled")]
        auto_lines = [
            "# SEKT0R autoload queue — one ELF per line, first runs first",
            *enabled,
            "",
        ]
        rows = ["# name\tstate\tsize_bytes"]
        for e in entries:
            f = self.www / e["name"]
            size = f.stat().st_size if f.is_file() else 0
            rows.append(f"{e['name']}\t{'enabled' if e.get('enabled') else 'disabled'}\t{size}")
        written = []
        for name, text in ((AUTOLOAD_TXT, "\n".join(auto_lines)), (PAYLOADS_TXT, "\n".join(rows) + "\n")):
            tmp = self.www / (name + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(self.www / name)
            written.append(self.www / name)
        return written

    def queue_add(self, name: str, enabled: bool = True) -> List[dict]:
        entries = self.queue_load()
        if not any(e["name"] == name for e in entries):
            entries.append({"name": name, "enabled": enabled})
        self.queue_save(entries)
        return entries

    def queue_remove(self, name: str) -> List[dict]:
        entries = [e for e in self.queue_load() if e["name"] != name]
        self.queue_save(entries)
        return entries

    def queue_set_enabled(self, name: str, enabled: bool) -> List[dict]:
        entries = self.queue_load()
        for e in entries:
            if e["name"] == name:
                e["enabled"] = enabled
        self.queue_save(entries)
        return entries

    def queue_move(self, name: str, delta: int) -> List[dict]:
        entries = self.queue_load()
        idx = next((i for i, e in enumerate(entries) if e["name"] == name), None)
        if idx is None:
            return entries
        new = max(0, min(len(entries) - 1, idx + delta))
        if new != idx:
            entries.insert(new, entries.pop(idx))
        self.queue_save(entries)
        return entries

    def queue_autoload(self) -> Optional[str]:
        """First enabled queue entry — the payload the autoloader boots."""
        for e in self.queue_load():
            if e.get("enabled"):
                return e["name"]
        return None

    def queue_sync_autoload(self) -> Optional[str]:
        """Mirror the queue's first enabled entry into payloads.autoload_elf."""
        target = self.queue_autoload()
        if target and target != self._autoload:
            self.set_autoload(target)
        return self._autoload or target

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
        self.queue_remove(clean)
        if self._autoload == clean:
            self.set_autoload("")
        return True
