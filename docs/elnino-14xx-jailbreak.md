# ElNino PS5 14.xx Jailbreak — SEKT0R Auto Jailbreak Tool

## Overview
ElNino (by BreadJS) is the WebKit-based PS5 jailbreak exploit for firmware
**14.00–14.42** (latest jailbroken: 14.42). SEKT0R Auto Jailbreak Tool v2.4.0
stages the ElNino serve tree, verifies it, and swaps it into place just like
the existing WebKit autoloader flow — with full backward compatibility for
PS5 3.00–13.60.

## Firmware → exploit mapping
| Firmware | Exploit | Method |
|----------|---------|--------|
| 3.00 – 13.60 | WebKit autoloader (Wobkot/itsPLK) | `webkit_autoloader` |
| 14.00 – 14.99 | ElNino (BreadJS) | `elnino` |

Selecting any 14.xx firmware in the GUI **auto-switches** the system method to
ElNino. Selecting anything below 14.00 switches back to the WebKit autoloader.

## How it works
1. **Download.** The ElNino host asset (zipball of the static serve tree) is
   downloaded from the configured `elnino_asset_url` and SHA-256 verified when
   a digest is pinned. Auto-update can resolve the latest branch zipball.
2. **Extract.** The zip is extracted into a clean `www_new` staging tree next
   to the live `www` root.
3. **FTP payload.** `payloads/ftpsrv-ps5.elf` is ensured (downloaded and
   SHA-256 verified) so the FTP payload method can boot payloads.
4. **Autoload overlay.** The selected payload is wired into `index.html`
   (`STANDALONE.payloads[0].args`), a `<base href="/">` is injected, and the
   installer ELF is copied into place if the chosen payload is absent.
5. **Validate.** `index.html` plus an `elfldr*.elf` are required; other
   Wobkot-only files are treated as non-critical for ElNino trees.
6. **Atomic swap.** The live `www` is replaced only after all checks pass;
   the old tree survives any failure.
7. **Manifest + queue.** `manifest.json` and `autoload.txt`/`payloads.txt` are
   regenerated for the staged tree.

## GUI
- **System page:** Exploit selector lists `webkit_autoloader` and `elnino`.
- **14.xx auto-switch:** Picking a 14.xx firmware sets ElNino and shows a
  warning hint (`fw_14xx_warn`) specific to the 14.xx ElNino flow.
- Picking a sub-14.00 firmware restores the WebKit autoloader.

## Backward compatibility
The WebKit autoloader host.py download, `--extract` staging, tree validation,
and manifest flow are unchanged. No existing 3.00–13.60 firmware support was
modified or removed.

## Tests
- `tests/test_download.py` — download_file retries/SHA-256, find_asset,
  verify_sha256, check_for_updates incl. elnino repo.
- `tests/test_orchestrator.py` — ElNino host-asset download (pinned URL,
  missing-URL error), autoload overlay, payload picking, tree validation,
  host-asset extraction, and the full mocked `download_all("14.42")` flow.
- Run: `uv run pytest tests/test_orchestrator.py tests/test_download.py -q`

## Configuration
`config/__init__.py` (upstream):
- `elnino_repo` — BreadJS/elnino
- `elnino_ref` — pinned ref (default `main`)
- `elnino_asset_url` — ElNino host zipball URL
- `elnino_asset_sha256` — optional pinned digest
- `firmware.exploit_map.elnino` — min 14.00 / max 14.99 / exploit `elnino`
- `firmware.supported` — includes 14.00–14.42
