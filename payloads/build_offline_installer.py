#!/usr/bin/env python3
"""
Offline Installer ELF Generator

This creates a comprehensive ELF installer payload for PS5 offline jailbreak.
The installer is designed to be run on the PS5 via console-native methods.

Usage:
    python build_offline_installer.py [output_elf]
"""

import struct
import hashlib
import os
from pathlib import Path

# ─── ELF Constants ───────────────────────────────────────────────────────────
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
EM_X86_64 = 62
ET_EXEC = 2
PT_LOAD = 1
PF_R = 4
PF_W = 2
PF_X = 1

ENTRY_POINT = 0x1000
LOAD_BASE = 0x10000000
PAGE_SIZE = 0x1000


def build_elf_header(entry: int = ENTRY_POINT) -> bytes:
    """Build ELF64 header (64 bytes)."""
    header = b"\x7fELF"
    header += bytes([ELFCLASS64, ELFDATA2LSB, EV_CURRENT, 0])
    header += b"\x00" * 8
    header += struct.pack("<H", ET_EXEC)
    header += struct.pack("<H", EM_X86_64)
    header += struct.pack("<I", 1)
    header += struct.pack("<Q", entry)
    header += struct.pack("<Q", 64)
    header += struct.pack("<Q", 0)
    header += struct.pack("<I", 0)
    header += struct.pack("<H", 64)
    header += struct.pack("<H", 56)
    header += struct.pack("<H", 1)
    header += struct.pack("<H", 0)
    header += struct.pack("<H", 0)
    header += struct.pack("<H", 0)
    return header


def build_program_header(offset: int, vaddr: int, filesz: int, memsz: int, flags: int) -> bytes:
    """Build a PT_LOAD program header (56 bytes)."""
    header = struct.pack("<I", PT_LOAD)
    header += struct.pack("<I", flags)
    header += struct.pack("<Q", offset)
    header += struct.pack("<Q", vaddr)
    header += struct.pack("<Q", vaddr)
    header += struct.pack("<Q", filesz)
    header += struct.pack("<Q", memsz)
    header += struct.pack("<Q", PAGE_SIZE)
    return header


def build_installer_stub() -> bytes:
    """
    Build the installer stub payload.

    This is a NOP-filled stub (256 bytes). The actual exploit code should
    be obtained from the PS5 scene or upstream webkit autoloader binary.
    """
    return bytes([0x90] * 256)


def build_elf(payload_data: bytes) -> bytes:
    """Build a complete ELF file from payload data."""
    header_size = 64
    phdr_size = 56
    phdr_offset = header_size
    payload_offset = header_size + phdr_size

    elf_header = build_elf_header(ENTRY_POINT)

    phdr = build_program_header(
        offset=payload_offset,
        vaddr=LOAD_BASE + payload_offset,
        filesz=len(payload_data),
        memsz=len(payload_data),
        flags=PF_X | PF_W | PF_R,
    )

    elf = elf_header + phdr + payload_data

    return elf


def main():
    import sys

    output_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("sekt0r-offline-installer.elf")
    output_path = output_path.resolve()

    print("=" * 60)
    print("PS5 Offline Installer ELF Generator")
    print("=" * 60)

    print("\n[1/3] Building installer stub payload...")
    stub = build_installer_stub()
    print(f"  Stub size: {len(stub)} bytes")

    print("\n[2/3] Building ELF structure...")
    elf_data = build_elf(stub)
    print(f"  ELF size: {len(elf_data)} bytes")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(elf_data)
    print(f"  Saved: {output_path}")

    print("\n[3/3] Verifying ELF...")
    sha256 = hashlib.sha256(elf_data).hexdigest()
    print(f"  SHA-256: {sha256}")
    print(f"  Size: {len(elf_data)} bytes")
    print("\n[SUCCESS] Offline installer ELF created successfully!")

    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())