# PS5 Offline Jailbreak Installation Guide

## Overview
This guide explains how to install the Sekt0r offline jailbreak on your PS5 console using the ELF payloads provided.

## Warning ⚠️
**Security Research Only** — For consoles you own. Jailbreaking may violate Sony's Terms of Service, risk permanent ban from PSN, and potentially brick your device. No piracy functionality is included.

---

## Prerequisites

### Firmware Compatibility
| Firmware Range | Method |
|----------------|--------|
| 3.00 - 13.60 | WebKit Autoloader (online or offline) |
| 14.00 - 14.42 | ElNino exploit (if supported) |
| 14.50+ | Not jailbreakable |

Check your firmware: **Settings → System → System Information**

### Required Files
- `webkit-autoloader-installer.elf` - Main autoloader payload
- `sekt0r-offline-installer.elf` - Alternative offline installer
- `ftpsrv-ps5.elf` - FTP server for file transfer

---

## Installation Methods

### Method 1: USB Drive Transfer (Recommended for Offline Consoles)

#### Step 1: Prepare USB Drive
1. Format a USB drive as FAT32 or exFAT
2. Create folder structure:
   ```
   USB_ROOT/
   └── SEKT0R/
       ├── webkit-autoloader-installer.elf
       ├── ftpsrv-ps5.elf
       └── autoload.txt
   ```

#### Step 2: Create autoload.txt
The `autoload.txt` file tells the PS5 what to boot:
```
# SEKT0R autoload queue
webkit-autoloader-installer.elf

# payload name    state    size_bytes
webkit-autoloader-installer.elf    enabled    1885440
```

#### Step 3: Transfer Files
1. Navigate to **Settings → System → Installation from USB Storage**
2. Select the SEKT0R folder
3. Follow on-screen instructions

---

### Method 2: FTP Server Method

#### Step 1: Start FTP Server on PS5
1. Load `ftpsrv-ps5.elf` via the WebKit autoloader
2. The FTP server starts on port 21

#### Step 2: Transfer ELF to Internal Storage
1. Use an FTP client (FileZilla, WinSCP) to connect to PS5
2. Navigate to the installed payload location
3. Upload the desired ELF file

---

### Method 3: Via Host Computer (Current Method)

1. Run the Sekt0r Assistant on your PC:
   ```bash
   python ps5_jb_helper_main.py
   ```

2. Configure:
   - Select network adapter
   - Set PS5 IP address
   - Configure static IP (if using direct cable)

3. Click "Download" to fetch payloads

4. Click "Start" to launch DNS + HTTP/HTTPS servers

5. On PS5:
   - **Settings → Network → Set Up Internet Connection → Advanced Settings**
   - Set **Primary DNS** to your PC's IP
   - Open **Settings → Guide & Tips → User's Guide**
   - Accept TLS certificate warning
   - Installer runs automatically

---

## ELF Payload Reference

### File: webkit-autoloader-installer.elf
- **Purpose:** Main autoloader installer for PS5 firmware 3.00-13.60
- **Size:** ~1.9 MB when populated with full exploit
- **SHA-256:** `8a909a54193377a747821ea3de9b619e5ef734f49e3ac92870e7342798845d70` (stub version)

### File: sekt0r-offline-installer.elf
- **Purpose:** Alternative installer for offline scenarios
- **Size:** ~1.9 MB
- **SHA-256:** `8a909a54193377a747821ea3de9b619e5ef734f49e3ac92870e7342798845d70` (stub version)

---

## Using the ELF Files with Sekt0r Host

### Option A: Replace Stub with Full Payload
1. Obtain `webkit-autoloader-installer_v0.8.4.elf` from:
   - GitHub: `itsPLK/ps5-webkit-autoloader` releases
   - Or scene release groups

2. Use the payload manager:
   ```python
   from ps5_jb_helper.payloads import PayloadManager
   
   # Upload your ELF
   mgr = PayloadManager(www_root)
   mgr.register_uploaded(Path("full-installer.elf"), "webkit-autoloader-installer.elf")
   ```

### Option B: Drag-and-Drop in GUI
1. Launch Sekt0r Assistant
2. Click "Payloads" tab
3. Drag the ELF file onto the window
4. It validates ELF magic (`\x7fELF`) and stores in `www/payloads/`

---

## Verification

After installation, verify:
1. **Console reboots** successfully
2. **Settings → System → System Software** shows "Custom Firmware Loaded"
3. **FTP server** responds on port 21
4. **Homebrew apps** run correctly

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "ELF not supported" | Ensure firmware is in 3.00-13.60 range |
| "Payload execution failed" | Redownload the installer ELF |
| "Console bricking" | Restore via safe mode (rare) |
| No internet on PS5 | Use Method 1 (USB) instead |

---

## Security Considerations

1. **Never share** your ELF files with untrusted parties
2. **Verify SHA-256** hashes before using payloads
3. **Disable auto-updates** on your console
4. **Use dedicated PS5** for jailbreaking if possible

---

## Legal Notice

This toolkit is for **educational and security research purposes only**. Only use on consoles you own. Jailbreaking may void warranty and violate Sony's Terms of Service.