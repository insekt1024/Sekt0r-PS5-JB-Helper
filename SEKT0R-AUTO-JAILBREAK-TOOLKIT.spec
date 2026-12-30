# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['ps5_jb_helper/gui/pyside6.py'],
    pathex=[],
    binaries=[],
    datas=[('ps5_jb_helper/i18n/en.json', 'ps5_jb_helper/i18n'), ('config.json', '.')],
    hiddenimports=['cryptography', 'pooch', 'jsonschema', 'ps5_jb_helper.config', 'ps5_jb_helper.download', 'ps5_jb_helper.orchestrator', 'ps5_jb_helper.payloads', 'ps5_jb_helper.cert', 'ps5_jb_helper.dns', 'ps5_jb_helper.http', 'ps5_jb_helper.network', 'ps5_jb_helper.selftest', 'ps5_jb_helper.usb', 'ps5_jb_helper.utils', 'ps5_jb_helper.i18n', 'ps5_jb_helper.dependency_updater'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='SEKT0R-AUTO-JAILBREAK-TOOLKIT',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
