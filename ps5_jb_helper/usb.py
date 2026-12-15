"""USB output writing for the SEKT0R jailbreak toolkit.

Writes the generated payload-queue files (``autoload.txt``, ``payloads.txt``,
``payloads_queue.json``) and optionally the queued payloads and the app log
to a *dedicated* folder on a removable USB drive, so the same files can be
carried to another PC or handed to console tooling.

Safety rules (trust boundary — writing to removable media):
- only paths inside ``<usb_root>/<cfg["usb"]["subdir"]>`` are ever written;
- existing files are replaced only inside that subdir, never deleted;
- copies are atomic (``.part`` tmp file + replace).
"""
from __future__ import annotations

import ctypes
import logging
import shutil
from pathlib import Path
from typing import Callable, List, Optional

from ps5_jb_helper.config import CFG
from ps5_jb_helper.payloads import (
    AUTOLOAD_TXT,
    PAYLOADS_TXT,
    QUEUE_NAME,
    PayloadManager,
)

logger = logging.getLogger("ps5_jb_helper.usb")

_DRIVE_REMOVABLE = 2  # Windows GetDriveTypeW


def list_usb_drives() -> List[Path]:
    """Removable drive roots (empty when none / unsupported platform)."""
    drives: List[Path] = []
    if hasattr(ctypes, "windll"):
        k = ctypes.windll.kernel32
        mask = k.GetLogicalDrives()
        for i in range(26):
            if mask & (1 << i):
                root = Path(f"{chr(65 + i)}:\\")
                if k.GetDriveTypeW(str(root)) == _DRIVE_REMOVABLE:
                    drives.append(root)
        return drives
    for base in ("/media", "/run/media", "/Volumes"):
        root = Path(base)
        if not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            if not entry.is_dir():
                continue
            drives.append(entry)
            if base != "/Volumes":
                for sub in sorted(entry.iterdir()):
                    if sub.is_dir():
                        drives.append(sub)
    return drives


def _atomic_copy(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    shutil.copyfile(src, tmp)
    tmp.replace(dest)


def export_outputs(
    usb_root: Path,
    www_root: Path,
    include_logs: bool = False,
    log_func: Optional[Callable[[str, str], None]] = None,
) -> List[Path]:
    """Copy the payload queue + txt files (and payloads/logs) to a USB drive.

    Writes only inside ``usb_root/<usb.subdir>``; returns the written paths.
    """
    usb_root = Path(usb_root)
    dest = usb_root / CFG.get("usb", {}).get("subdir", "SEKT0R-OUTPUT")
    dest.mkdir(parents=True, exist_ok=True)
    www_root = Path(www_root)
    written: List[Path] = []

    # 1) generated txt / queue files (regenerated fresh)
    mgr = PayloadManager(www_root, log=logger)
    for f in mgr.queue_write_txt():
        _atomic_copy(f, dest / f.name)
        written.append(dest / f.name)
    queue_file = www_root / QUEUE_NAME
    if queue_file.is_file():
        _atomic_copy(queue_file, dest / QUEUE_NAME)
        written.append(dest / QUEUE_NAME)

    # 2) the queued payloads themselves
    for entry in mgr.queue_load():
        src = www_root / entry["name"]
        if src.is_file():
            out = dest / "payloads" / entry["name"]
            try:
                _atomic_copy(src, out)
                written.append(out)
            except OSError as exc:
                logger.warning("USB export skipped %s: %s", entry["name"], exc)

    # 3) optional log
    if include_logs:
        log_file = www_root.parent / "ps5_jb_helper.log"
        if log_file.is_file():
            try:
                _atomic_copy(log_file, dest / "ps5_jb_helper.log")
                written.append(dest / "ps5_jb_helper.log")
            except OSError as exc:
                logger.warning("USB export skipped log: %s", exc)

    if log_func:
        log_func(f"USB export: {len(written)} file(s) → {dest}")
    return written


__all__ = ["list_usb_drives", "export_outputs"]