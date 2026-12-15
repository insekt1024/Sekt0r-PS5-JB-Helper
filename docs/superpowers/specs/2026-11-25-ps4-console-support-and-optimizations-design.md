# Design: Unified PS5 + PS4 one-click helper + optimizations

Date: 2026-11-25
Status: Proposed (calls made by agent — user's answers to the prioritization
questions timed out; every call below is marked **[agent call]** and is
correctable in one reply).

## Intent

The user asked to (a) optimize the program, (b) add the `webfile_mgr` payload
from `owendswang/ps5-web-file-manager`, and (c) add PS4 jailbreaking to the
program "just as easy as the PS5 method".

Recon findings that shape the design:

1. **webfile_mgr is already integrated** (`ps5_jb_helper/config/__init__.py` →
   `payloads.registry`). URL verified live (HTTP 200, v1.14, 854,728 bytes).
   Two gaps: `sha256` is `null` (download is unverified) and `config.json`'s
   `payloads.optional` has drifted from `DEFAULT_CONFIG` (silently repaired by
   deep-merge today). **Fixed by parent**: sha256 `8493c0bd…e231` pinned in
   `DEFAULT_CONFIG`, elf added to `config.json` optional list.
2. **A dead monolith duplicates the whole toolkit.** `ps5_jb_helper.py`
   (1,227 lines) contains a second copy of the DNS server, cert, downloader and
   a tkinter `App`. The packaging entry points disagree: `ps5_jb_helper.spec`
   builds `ps5_jb_helper_main.py` (package-based) while `build_nuitka.py` line 38
   builds the monolith. Nuitka builds therefore ship the old code path.
   **[agent call: treat the monolith as dead]**
3. **PS4 fits the same architecture.** The PS4 User's Guide resolves through the
   same `manuals.playstation.net` domain, so the existing DNS redirect + local
   HTTP/HTTPS server carries over unchanged. Only the served content and the
   firmware matrix differ.
4. **A suitable upstream exists.** `EEJTek/PS4-Offine-Host` (PSPULSE) is a
   self-contained static host hub: root `index.html` firmware selector, per-FW
   pages, bundled `goldhen.bin` and patch binaries, ~5.8 MB zip, offline cache
   manifests, firmware 5.05–13.52. It is fetched the same way the PS5 host
   (`arg0WAK/WAK1360-Relapse`) is fetched today, with a pinned commit
   (`845ede068fb1…`) and zip sha256 (`3f0c93284d…`).
   **[agent call: User-Guide DNS host, not PPPwn]** — it reproduces the PS5
   one-click flow; PPPwn (FW 7.00-11.00, Ethernet + USB payload) is a different
   flow and is left out (YAGNI until asked).

## Goals

- One program, one window, a **console selector (PS5 / PS4)**; both consoles
  keep the existing flow: download → start server → set DNS on console → open
  User's Guide → payloads.
- Verified downloads: every payload/host fetch pinned to a SHA-256 that is
  actually checked.
- Single source of truth: no dead duplicate module; config defaults and
  `config.json` agree; both build systems build the same entry point.

## Non-goals / anti-goals

- No PPPwn, no homebrew-enabler authoring, no piracy content, no PSN-content
  hosting.
- No second application/window for PS4.
- No rewrite of the GUI toolkit (PySide6 stays primary).

## Constraints

- Python 3.9+, stdlib + existing deps only (`pooch`, `cryptography`,
  `PySide6`) plus `jsonschema` (now required: `config.validate_config` uses it).
- Bilingual EN/FA UI strings (user's standing convention).
- Placeholders only for secrets; no real credentials in repo files.
- Commit/push only after all gates pass (user's standing hard gate).

## Approach considered

| Option | Trade-off |
|---|---|
| A. Console-aware core + selector in one window (chosen) | Smallest diff that delivers both consoles; one window, shared machinery |
| B. Second standalone app for PS4 | Duplicates DNS/HTTP/cert/GUI — exactly the drift that produced the dead monolith |
| C. PPPwn-only PS4 path | Breaks "just as easy as PS5"; different transport (PPPoE + USB) |
| D. Keep the tkinter fallback | More UI work and a second dead monolith to maintain; PySide6 is pinned and the GUI port is done. **[agent call: drop tkinter, port not needed]** |

## Design

### Config (`ps5_jb_helper/config/__init__.py`, `config.json`) — LANDED

- `active_console(cfg)` returns a unified view:
  `{"name", "label", "upstream", "payloads", "firmware", "block_domains",
  "www_dir"}`; PS5 maps the existing flat keys, PS4 deep-merges the
  `console.ps4` block over `PS4_CONSOLE_DEFAULT`. Re-exported from
  `ps5_jb_helper/__init__.py`.
- Schema gained `console` (`selected` enum ps5/ps4 + `ps4` overrides) and
  `payloads.registry`; `config.json` carries both, default `"ps5"`.

### Core (`orchestrator`, `utils`) — Task A

- `download_all(www_root, log, progress, config, console=None)`: `None` keeps
  today's PS5 behavior byte-identical. A console view adds PS4 mode: fetch the
  pinned host zip (sha256 verified), no overlay, no ftpsrv payload,
  required-files from `console["payloads"]["required"]`, same atomic
  staging/swap, manifest written.
- `verify_www(www_root, required_files, console="ps5")` and
  `compute_required_files(config, console=None)` keep old signatures; the PS4
  branch checks index.html + required files, not PS5 overlay artifacts.

### GUI — Tasks B

- PySide6: console combo at top; on switch mutate `CFG["console"]["selected"]`
  in place + `save_config` (no rebinding of the module attr), then recompute
  title/subtitle/fw_warn/DNS label/steps/firmware/started/test_pass from i18n
  (`*_ps4` key variants added to `en.json`/`fa.json`), serve the console's
  `www_dir`, pass `block_domains` from the console view into the DNS server,
  and pass `console=` to `download_all` when its signature supports it.

### Integrity / drift fixes — LANDED

- `jsonschema` added to `requirements.txt`.
- `test_download_file_from_local` built an invalid Windows `file://` URL
  (`"file://"+str(win_path)`) → `Path.as_uri()`.
- webfile_mgr sha256 pinned + listed in both default config and `config.json`.

### Build / dedup — Task D

- `build_nuitka.py` builds the package entry `ps5_jb_helper_main.py`, not the
 monolith; delete `ps5_jb_helper.py` (1,227 lines) and any import of it;
  `ps5_jb_helper.spec` drops the tkinter hiddenimports;
  README documents PS4 (firmware 5.05-13.52, User's Guide page, same DNS host)
  and the verified webfile_mgr payload.

### Tests

- New `tests/test_console_core.py` (Task A): no-network tests — `active_console`
  view shape, ps5 path unchanged, ps4 host-zip sha256 match/mismatch,
  `verify_www` ps4 behavior — plus a REAL e2e PS4 download into a temp dir.
- Parent runs the full gate once at integration: `.venv python -m pytest tests/ -q`.

## Sequencing (parent-owned integration)

1. Parent: design doc, config core + i18n keys (hottest shared files).
2. Parallel children: (A) orchestrator/utils, (B) PySide6 GUI,
   (D) build fix + monolith deletion + README.
3. Parent: run the full gate, review child claims, report.
