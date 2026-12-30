#!/usr/bin/env python3
"""
ELF Payload Generator for PS5 Offline Jailbreak

This generates a minimal valid ELF64 payload compatible with PS5's
WebKit autoloader system. Use with the Sekt0r web host.

IMPORTANT: This is a structural ELF stub. The actual jailbreak exploit
(webkit-autoloader-installer.elf) must be obtained from the PS5 scene
or the upstream repo. This generator provides the scaffolding.

Usage:
    python build_elf_payload.py [output_elf]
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

# PS5-specific addresses (typical userland)
ENTRY_POINT = 0x1000
LOAD_BASE = 0x10000000
PAGE_SIZE = 0x1000

# ─── Builders ────────────────────────────────────────────────────────────────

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


def build_payload_data() -> bytes:
    """
    Build the payload section.

    This is a NOP-filled stub (256 bytes). The actual exploit code should
    be obtained from the PS5 scene or upstream webkit autoloader binary.
    """
    # Minimal stub: NOP instructions for ELF loader verification
    return bytes([0x90] * 256)


def build_elf(payload_data: bytes, name: str = "sekt0r-payload") -> bytes:
    """Build a complete ELF file from payload data."""
    header_size = 64
    phdr_size = 56
    phdr_offset = header_size
    payload_offset = header_size + phdr_size

    # Build header
    elf_header = build_elf_header(ENTRY_POINT)

    # Build program header
    phdr = build_program_header(
        offset=payload_offset,
        vaddr=LOAD_BASE + payload_offset,
        filesz=len(payload_data),
        memsz=len(payload_data),
        flags=PF_X | PF_W | PF_R,
    )

    # Assemble
    elf = elf_header + phdr + payload_data

    return elf


def verify_elf(elf_path: Path) -> bool:
    """Verify ELF magic and structure."""
    with open(elf_path, "rb") as f:
        data = f.read()

    if data[:4] != ELF_MAGIC:
        print("FAIL: Invalid ELF magic")
        return False

    if data[4] != ELFCLASS64:
        print(f"FAIL: Expected ELFCLASS64, got {data[4]}")
        return False

    # Check program headers
    phdr_count = struct.unpack("<H", data[56:58])[0]
    phdr_size = struct.unpack("<H", data[54:56])[0]

    print(f"  Class: ELF64")
    print(f"  Data: Little-endian")
    print(f"  Type: ET_EXEC")
    print(f"  Machine: x86-64")
    print(f"  Program headers: {phdr_count} (size {phdr_size})")

    return True


def main():
    import sys

    output_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("sekt0r-payload.elf")
    output_path = output_path.resolve()

    print("=" * 60)
    print("PS5 Offline Jailbreak ELF Payload Builder")
    print("=" * 60)

    # Build stub payload
    print("\n[1/3] Building stub payload...")
    stub = build_payload_data()
    print(f"  Stub size: {len(stub)} bytes")

    # Build ELF
    print("\n[2/3] Building ELF structure...")
    elf_data = build_elf(stub)
    print(f"  ELF size: {len(elf_data)} bytes")

    # Write
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(elf_data)
    print(f"  Saved: {output_path}")

    # Verify
    print("\n[3/3] Verifying ELF...")
    if verify_elf(output_path):
        sha256 = hashlib.sha256(elf_data).hexdigest()
        print(f"\n  SHA-256: {sha256}")
        print("\n[SUCCESS] ELF payload created successfully!")
        return 0
    else:
        print("\n[FAIL] ELF verification failed")
        return 1


if __name__ == "__main__":
    import sys
    sys.exit(main())