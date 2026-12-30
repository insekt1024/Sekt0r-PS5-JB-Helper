#!/usr/bin/env python3
"""
Nuitka build script for SEKT0R AUTO JAILBREAK TOOLKIT.
Builds a single-file Windows executable using the PySide6 UI (new sidebar-nav UX).
"""
import subprocess
import sys
import os

def build():
    # Ensure we're in the right directory
    os.chdir(os.path.dirname(os.path.abspath(__file__)))

    # Nuitka command — builds the PySide6 UI entry point (ps5_jb_helper/gui/pyside6.py)
    # instead of the legacy tkinter entry point (ps5_jb_helper_main.py).
    cmd = [
        sys.executable, "-m", "nuitka",
        "--onefile",
        "--windows-console-mode=hide",
        "--product-name=SEKT0R AUTO JAILBREAK TOOLKIT",
        "--product-version=2.4.0",
        "--file-version=2.4.0",
        "--file-description=SEKT0R AUTO JAILBREAK TOOLKIT - Self-host WebKit autoloader",
        "--copyright=MIT License - Security Research Only",
        "--assume-yes-for-downloads",
        "--enable-plugin=pyside6",
        "--include-package=cryptography",
        "--include-package=pooch",
        "--include-package=ps5_jb_helper",
        "--include-data-dir=ps5_jb_helper/i18n=ps5_jb_helper/i18n",
        # Data files to bundle
        "--include-data-file=config.json=config.json",
        # (assets/ is created at runtime by ensure_cert; nothing to pre-bundle)
        # Optimizations (NO --lto=yes: Zig backend long-double math link errors)
        "--remove-output",
        # Output
        "--output-dir=dist",
        "--output-filename=SEKT0R-AUTO-JAILBREAK-TOOLKIT.exe",
        "ps5_jb_helper/gui/pyside6.py",
    ]

    print("Running:", " ".join(cmd))
    result = subprocess.run(cmd, capture_output=False)
    return result.returncode

if __name__ == "__main__":
    rc = build()
    sys.exit(rc)