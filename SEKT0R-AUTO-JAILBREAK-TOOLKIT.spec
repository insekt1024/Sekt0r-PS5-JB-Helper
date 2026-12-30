# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for SEKT0R AUTO JAILBREAK TOOLKIT.

Produces a single-file windowed EXE from the PySide6 UI entry point.
Bundles i18n/en.json + config.json as data files.
"""
import sys
from pathlib import Path

# Repo root on sys.path so `ps5_jb_helper` resolves as a package.
a = Analysis(
    ["ps5_jb_helper/gui/pyside6.py"],
    pathex=["."],
    binaries=[],
    datas=[
        ("ps5_jb_helper/i18n/en.json", "ps5_jb_helper/i18n"),
        ("config.json", "."),
    ],
    hiddenimports=[
        "ps5_jb_helper.config",
        "ps5_jb_helper.download",
        "ps5_jb_helper.orchestrator",
        "ps5_jb_helper.payloads",
        "ps5_jb_helper.cert",
        "ps5_jb_helper.dns",
        "ps5_jb_helper.http",
        "ps5_jb_helper.network",
        "ps5_jb_helper.selftest",
        "ps5_jb_helper.usb",
        "ps5_jb_helper.utils",
        "ps5_jb_helper.i18n",
        "ps5_jb_helper.dependency_updater",
        "ps5_jb_helper.gui.pyside6",
        "cryptography",
        "cryptography.hazmat.primitives.serialization",
        "cryptography.hazmat.primitives.asymmetric.rsa",
        "cryptography.x509",
        "cryptography.x509.oid",
        "pooch",
        "jsonschema",
        "jsonschema._format",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=None,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=None)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="SEKT0R-AUTO-JAILBREAK-TOOLKIT",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
