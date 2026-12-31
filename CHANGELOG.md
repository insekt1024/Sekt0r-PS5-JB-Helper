# Changelog

## 2.4.1 — 2027-01-01

### Fixed
- Firmware matrix corrected to the real ElNino 14.xx line (14.00, 14.10, 14.20, 14.22, 14.23,
  14.40, 14.42); removed non-existent 14.01/14.30; `max_version` 14.99 -> 14.42 in `config.json`
  and package defaults; ElNino `exploit_map` clamped to 14.00-14.42.
- README: stale "14.00+ cannot be jailbroken" claims replaced with ElNino 14.00-14.42 support;
  unsupported-banner note now reads "above 14.42"; pointer to docs/elnino-14xx-jailbreak.md.
- Version bumped to 2.4.1 across package, config defaults, GUI APP_VER, dependency-updater
  User-Agent, build_nuitka.py.
- tests: firmware-matrix assertions cover the seven real 14.xx firmwares.

## 2.0.0 — 2026-12-15

### Added
- PS4 support (GoldHEN / PSPulse offline host, FW 5.05 – 13.52) alongside the PS5
  WebKit autoloader flow, sharing the same DNS + HTTPS host machine:
  `ps5_jb_helper_main.py --console ps4|ps5`.
- Payload management API: upload, filename sanitization, size cap,
  autoload selection + auto-install toggle (`PayloadManager.register_uploaded`,
  `set_autoload`).
- Qt GUI payload table (size/hash/autoload columns), drag-and-drop upload,
  connected-console status line, served-version display, unsupported-FW
  warning (Lane E, TASK-31..36).
- `webfile-manager.elf` (owendswang/ps5-web-file-manager v1.14) registered
  with pinned SHA-256.
- USB export helper (`--export-usb`).
- Self-test end-to-end checks: new serve tree, `autoload.txt` /
  `payloads.txt`, firmware detection probe, DNS/HTTPS regressions.
- `run.bat` launcher fix (uses `python -c "import PySide6"` probe and runs the
  GUI as a module).

### Fixed
- Qt GUI: `refresh_payloads` re-entered `on_autoload_changed` ~330 levels deep
  via `blockSignals(False)` + `setCurrentText` (RecursionError, slot spam).
  Signals now stay blocked across the whole combo rebuild.
- `save_config` is now atomic (tmp + replace); a failed write can no longer
  truncate `config.json` to 0 bytes.
- tkinter `App._elev()` crashed with `NameError: os` (os only imported in
  sibling methods) — module-level import added.
- `main()` raised `SyntaxError: name 'WWW' is used prior to global declaration`.
- Self-test HTTPS check crashed on `str` vs `bytes` body comparison.
- Self-test `payloads.txt` check was self-contradictory (first non-comment line
  had to start with `#`) — header/first-payload line split per file.
- Self-test output crashed Windows cp1252 consoles on the `→` character —
  stdout/stderr reconfigured to UTF-8.
- Qt window geometry: `closeEvent` saved it, nothing restored it —
  `_restore_geometry()` added (Qt base64 or tkinter `WxH+X+Y`).
- Stale PS4 host name in `config.json` (`EEJTek/PS4-Offine-Host` →
  `JTekLtd/PS4-Offine-Host`, matching the pinned zip URL).
- Dead monolith and WAK1360-specific code paths removed.

### Changed
- Version bumped to 2.0.0 across `pyproject.toml`, package `__version__`,
  `config.json`, both GUIs, HTTP server version, download user agent and the
  Nuitka build metadata.

## 1.4.0 and earlier
Historical versions: WebKit autoloader self-host groundwork (pinned upstream
`itsPLK/ps5-webkit-autoloader` @ `v0.8.4`, serve-tree staging, DNS/HTTPS host,
i18n EN/FA). See `docs/upstream-map.md` for upstream pins.