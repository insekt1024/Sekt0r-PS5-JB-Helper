# SEKT0R AUTO JAILBREAK TOOLKIT

A self-contained, cross-platform tool to host the **WebKit autoloader** (PS5: firmware 3.00–13.60 via `manuals.playstation.net` redirect; firmware 14.00–14.42 via the ElNino WebKit chain (see `docs/elnino-14xx-jailbreak.md`); PS4: PSPulse/GoldHEN 5.05–13.52 via the PS4 User Guide page, same DNS+HTTPS host machinery) on your PC, so you can jailbreak your PS5 by simply connecting a LAN cable and entering a DNS address on the console.

> ⚠️ **Security Research Only** — For consoles you own. No piracy content included. Use at your own risk (ban/brick possible). Firmware 14.00–14.42 is handled by the ElNino WebKit chain; PS5 cannot be downgraded. Turn OFF automatic updates.

---

## Features

- **One-click download** — Fetches the pinned upstream host asset (`itsPLK/ps5-webkit-autoloader` @ `v0.8.4`, SHA-256 verified), extracts the serve tree, applies self-host shims + autoload overlay, then the FTP payload
- **Integrity verified** — SHA-256 checks, manifest tracking (upstream repo/ref + installer hash), required-files gate before the tree goes live
- **Autoloader GUI** — Choose the autoload `.elf` (installer elf auto-picked by default), toggle auto-install, live console last-hit status, served-version display, and a firmware-support warning banner (EN/FA)
- **Payload pane** — Drag-and-drop / add `.elf` payloads (ELF magic `\x7fELF` validated), per-payload size + hash display, stored under `www/payloads/`
- **Local DNS + HTTP/HTTPS** — Redirects Sony's User Guide domains to your PC; blocks update domains
- **Self-signed TLS cert** — Auto-generates certificate for `manuals.playstation.net` (PS5 accepts the warning)
- **Cross-platform GUI** — Dark-themed PySide6 UI (tkinter fallback), bilingual EN/FA
- **Admin helpers** — Set static IP, restore DHCP, add firewall rules (Windows UAC)
- **CLI self-test** — `python ps5_jb_helper_main.py --self-test` — headless end-to-end gate (download, serve, DNS/HTTPS probes) with exit code
- **Config-driven** — All parameters in `config.json` (ports, IPs, upstream sources, payloads, autoload elf)
- **Modular architecture** — Clean separation of concerns for maintainability (v1.2.0)
- **DNS caching** — Response caching for improved performance (v1.2.0)
- **JSON schema validation** — Config validation with detailed error messages (v1.2.0)
- **Reduced cert validity** — 1-year cert lifetime for better security (v1.2.0)

---

## Quick Start

### Windows (Recommended)
```cmd
run.bat
```

### Python (Any OS)
```bash
python ps5_jb_helper_main.py
```

### Headless self-test (no console needed)
```bash
python ps5_jb_helper_main.py --self-test
# exit 0 = all DNS/HTTP/HTTPS probes passed
```

### Build Standalone EXE (Nuitka onefile)
```bash
pip install -r requirements.txt nuitka
python build_nuitka.py
# Output: dist/SEKT0R-AUTO-JAILBREAK-TOOLKIT.exe
```

---

## Usage

1. **Connect** LAN cable between PC and PS5 (or both into same router)
2. **Launch** the app → select your network adapter
3. **Click "1 · Download / Update files"** — waits for green "ready" status
4. **Click "2 · Start server"** — DNS (53), HTTP (80), HTTPS (443) start
5. **On PS5:**
   - Settings → Network → Set Up Internet Connection → Wired LAN → Advanced Settings
   - **Direct cable:** Click "Set static IP (admin)" in app, then on PS5 set:
     - IP: `192.168.100.2`
     - Subnet: `255.255.255.0`
     - Gateway: `192.168.100.1`
   - **Same router:** Leave IP settings on Automatic
   - DNS Settings → Manual → Primary DNS: **the IP shown in app** · Secondary: `0.0.0.0`
6. **Open** Settings → Guide & Tips → User's Guide → **Accept certificate warning**
7. **Autoloader page loads** → the chosen autoload `.elf` runs automatically (may need a few reloads — WebKit is finicky). Unsupported firmware shows a warning banner instead.
8. **After success** → open **PAYLOADS** to add/remove `.elf` payloads (drag-and-drop), or hit **FTP Server** (`ftpsrv-ps5.elf`) for file transfer

To change the boot payload: **Autoload** combo (default = latest staged installer elf) + **Auto-install** checkbox in the main window. The selection persists to `config.json` (`payloads.autoload_elf`).

---

## Supported Firmware

| Range | Exploit | Status |
|-------|---------|--------|
| 3.00 – 13.60 | WebKit autoloader (software only) | ✅ Supported |
| 14.00 – 14.42 | ElNino (BreadJS/Ascend/GK1899, browser WebKit) | ✅ Supported (14.42 latest; 14.42/14.22 mixed user reports; needs ElKerninoStuff/nexHEN for full FPKG/homebrew) |

Full list in `config.json` → `firmware.supported`. The GUI shows a warning banner when the connected console reports an unsupported firmware.

---

## Payloads

| Payload | Purpose |
|---------|---------|
| **webkit-autoloader-installer_v0.8.4.elf** | Autoloader entry (staged from upstream, auto-selected by default) |
| **shared/elfldr-ps5-v0.27-b57d0e9.elf** | ELF loader (upstream `shared/`) |
| **shared/kexp-v0.8-24cf6e5.bin** | Kernel exploit binary (upstream `shared/`) |
| **ftpsrv-ps5.elf** | FTP server for file transfer |
| webfile-manager.elf | Web file manager (owendswang/ps5-web-file-manager) for PS5 LAN file access |

Optional payloads are managed by the **payload manager** and downloadable
via the UI. Their source URL and SHA-256 are registered in
`config/__init__.py` under `payloads.registry` (SHA-256 is validated at
download unless left `null`). Uploaded payloads must be real ELF binaries
(`\x7fELF` magic is checked; `.elf` suffix alone is not enough).

---

## Network Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 53 | UDP | DNS (redirects Sony guide domains) |
| 80 | TCP | HTTP (fallback) |
| 443 | TLS | HTTPS (User Guide + autoloader page) |

**Port 53 conflict?** Windows ICS (Internet Connection Sharing) often holds UDP 53. Disable ICS or use direct-cable + static IP mode.

---

## Configuration

Edit `config.json` to customize:
- Upstream (`upstream`): pinned host asset URL + SHA-256, exploit repo/ref, ftpsrv, legacy WAK1360 fallback
- Network ports, static IP, DNS upstreams
- Payloads: required/optional lists, registry URLs, `autoload_elf`, `auto_install`, max upload size
- GUI theme, colors, window size
- Logging level, format

---

## Project Structure

```
ps5-jb-helper/
├── ps5_jb_helper_main.py   # Main application entry point (GUI + --self-test CLI)
├── build_nuitka.py         # Nuitka onefile Windows build
├── ps5_jb_helper/          # Modular package
│   ├── __init__.py         # Package exports and constants
│   ├── config/             # Configuration loading & validation
│   ├── dns/                # DNS server with domain filtering
│   ├── http/               # HTTP/HTTPS servers for hosting + FW classifier
│   ├── download/           # Robust downloader with retry & verification
│   ├── cert/               # TLS certificate management
│   ├── network/            # Network interface & admin helpers
│   ├── utils/              # Logging, verification, utilities
│   ├── orchestrator/       # Download orchestration (staging → swap)
│   ├── payloads/           # Payload manager (ELF validation, registry)
│   ├── gui/                # PySide6 GUI (payload pane, autoload controls)
│   ├── selftest/           # End-to-end self-test
│   └── i18n/               # Internationalization (EN/FA)
├── config.json             # All tunable parameters
├── run.bat                 # Windows launcher
├── ps5_jb_helper.spec      # PyInstaller build spec
├── assets/
│   ├── manuals.crt         # TLS cert (auto-generated if missing)
│   └── manuals.key         # TLS key (auto-generated if missing)
└── www/                    # Downloaded at runtime (git-ignored)
    ├── index.html          # Autoloader page (overlay: autoload args + base href)
    ├── app.js, style.css   # Upstream app entry
    ├── src/                # JS modules (firmware, helper, force-ready shims)
    ├── assets/             # CSS shim
    ├── payloads/           # .elf/.bin payloads + payloads.json
    ├── shared/             # elfldr + kexp (upstream)
    ├── vendor/wobkot/      # Vendored wobkot (upstream)
    └── offsets/            # Firmware-specific offsets (3.00–13.60)
```

---

## Requirements

- Python 3.9+ (tkinter included by default)
  - **Required by default:** `cryptography` for auto TLS cert generation.
    ```bash
    pip install -r requirements.txt
    ```
  - Without it, provide `assets/manuals.crt` + `manuals.key` manually.
- `PySide6>=6.7` — default GUI toolkit (tkinter fallback still runs
  `ps5_jb_helper_main.py` if PySide6 is missing).
- `pooch` — payload/host-page downloads with checksums and retry.
- Nuitka — only for `python build_nuitka.py`.

---

## Building from Source

```bash
git clone <this-repo>
cd ps5-jb-helper
python -m pytest -q                        # unit + integration tests
python ps5_jb_helper_main.py --self-test   # live end-to-end gate
python build_nuitka.py                     # dist/SEKT0R-AUTO-JAILBREAK-TOOLKIT.exe
```

---

## ELF Payloads

Pre-built ELF installer payloads are available in `payloads/sekt0r-webpack/`:

- `webkit-autoloader-installer.elf` - PS5 webkit autoloader installer (stub structure)
- `sekt0r-offline-installer.elf` - Alternative offline installer

### Generating ELF Payloads
```bash
# Generate a new ELF payload stub
python payloads/build_elf_payload.py [output.elf]

# Generate an offline installer
python payloads/build_offline_installer.py [output.elf]
```

### Using ELF Payloads with PS5

#### Method 1: USB Drive Transfer (Offline Installation)
1. Copy ELF to USB at `SEKT0R/webkit-autoloader-installer.elf`
2. Create `autoload.txt`:
   ```
   # SEKT0R autoload queue
   webkit-autoloader-installer.elf
   ```
3. Install via **Settings → System → Installation from USB Storage**

#### Method 2: Via Host Server
1. Launch Sekt0r Assistant
2. Drag ELF file to Payload pane
3. ELF validates and serves via HTTPS
4. Open PS5 User's Guide → autoloader runs automatically

### Integrating with Sekt0r Assistant
```python
from pathlib import Path
from ps5_jb_helper.payloads import PayloadManager

# Upload and validate ELF
www_root = Path("path/to/www")
mgr = PayloadManager(www_root)
mgr.register_uploaded(Path("installer.elf"), "webkit-autoloader-installer.elf")
```

### Documentation
See `payloads/offline_install_guide.md` for detailed installation instructions.

---

## Troubleshooting

| Issue | Fix |
|-------|-----|
| "DNS not resolving on PS5" | Verify PC IP in app matches PS5 Primary DNS; disable IPv6 on PS5 |
| "Certificate warning on PS5" | Normal — accept it (self-signed for `manuals.playstation.net`) |
| "Autoloader page stalls" | Reload User's Guide a few times; WebKit race condition is normal |
| "Firmware not supported" banner | Console is below 3.00 or above 14.42 — nothing to run |
| "Upload rejected" | File is not an ELF binary — only `\x7fELF`-magic payloads are served |
| "Download fails" | Check internet; GitHub rate limits; retry (auto-retries 3x) |
| "No adapters found" | Ensure PC has IPv4 address; try Refresh button |

---

## License

MIT (this code). Upstream content retains original licenses:
- **ps5-webkit-autoloader** (itsPLK) — upstream license
- **wobkot** — upstream license (vendored under `www/vendor/wobkot`)
- **WAK1360-Relapse** — GPL-3.0 (legacy fallback, `config.json` → `upstream.legacy_fallback`)
- **ftpsrv** — Upstream license

---

## Credits

- **WebKit autoloader** — itsPLK
- **Relapse exploit (legacy fallback)** — arg0WAK, TheOfficialFloW, et al.
- **ftpsrv** — ps5-payload-dev
- **PS5 Jailbreak research** — The entire PS5 scene

---

## Disclaimer

**For educational/security research purposes only.** Only use on consoles you own. Jailbreaking may violate Sony's ToS, risk permanent ban from PSN, and potentially brick your device. The authors accept no liability.