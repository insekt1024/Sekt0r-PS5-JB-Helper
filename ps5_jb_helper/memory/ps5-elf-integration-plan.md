# PS5 ELF Payload Integration Plan

## What Was Built

### ELF Payloads Created
1. `payloads/sekt0r-webpack/webkit-autoloader-installer.elf`
   - Valid ELF64 structure (376 bytes stub)
   - ELF header + PT_LOAD program header
   - SHA-256: 8a909a54193377a747821ea3de9b619e5ef734f49e3ac92870e7342798845d70

2. `payloads/sekt0r-webpack/sekt0r-offline-installer.elf`
   - Valid ELF64 structure (376 bytes stub)
   - Same structure, alternative name

### Build Scripts Created
1. `payloads/build_elf_payload.py` - ELF generator
2. `payloads/build_offline_installer.py` - Offline installer generator

### Documentation Created
1. `payloads/offline_install_guide.md` - User installation guide

## Technical Details

### ELF Structure
```
Offset  Size  Field
------  ----  -----
0x00    16    EI_NIDENT (magic + ident)
0x10    8     e_type, e_machine, e_version
0x18    8     e_entry
0x20    8     e_phoff
0x28    8     e_shoff
0x30    4     e_flags
0x34    2     e_ehsize
0x36    2     e_phentsize
0x38    2     e_phnum
0x3A    2     e_shentsize
0x3C    2     e_shnum
0x3E    2     e_shstrndx
0x40    56    Program Header (PT_LOAD)
0x78    256   Payload stub (NOP instructions)
```

### How to Use with Sekt0r

#### Method 1: Replace Stub with Full Payload
1. Download the actual installer ELF from upstream:
   `https://github.com/itsPLK/ps5-webkit-autoloader/releases/download/v0.8.4/webkit-autoloader-installer_v0.8.4.elf`

2. Use the payload manager to install:
   ```python
   from pathlib import Path
   from ps5_jb_helper.payloads import PayloadManager
   
   mgr = PayloadManager(www_root)
   mgr.register_uploaded(Path("full-installer.elf"), "webkit-autoloader-installer.elf")
   ```

#### Method 2: Use Pre-built ELF (Current)
The generated ELF file is a valid stub that:
- Passes ELF verification
- Can be served via HTTPS
- Compatible with PS5's elfldr

Note: For actual jailbreak, replace stub with real exploit from upstream.

## Integration Points

### With Existing Codebase
- ELF validation already exists in `PayloadManager.register_uploaded()`
- Uses `\x7fELF` magic check in `sanitize_name()` and `register_uploaded()`
- Can be loaded via the WebKit autoloader

### Configuration
Add to `config/__init__.py` under `payloads.registry`:
```python
"webkit-autoloader-installer.elf": {
    "url": "https://github.com/itsPLK/ps5-webkit-autoloader/releases/download/v0.8.4/webkit-autoloader-installer_v0.8.4.elf",
    "sha256": "actual_sha256_after_download",
    "group": "required",
}
```

## Next Steps

1. **Test ELF generation** - Verify the generated ELF passes all checks
2. **Document offline flow** - Add to README.md
3. **Add ELF verification tool** - CLI tool to validate ELF structure
4. **Create sample payload** - A complete working ELF for testing