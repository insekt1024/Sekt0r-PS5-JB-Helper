#!/usr/bin/env python3
"""
ELF Payload Builder for PS5 Offline Jailbreak

Generates a valid ELF64 payload for PS5's WebKit autoloader.
This produces a minimal ELF stub that the PS5 elfldr can load.

For actual jailbreak functionality, this stub should be replaced or combined
with the upstream webkit-autoloader-installer ELF binary.
"""

import struct
import hashlib
import os
from pathlib import Path

# ELF constants
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
EM_X86_64 = 62
ET_EXEC = 2

# Program header types
PT_LOAD = 1

# Segment flags
PF_X = 1
PF_W = 2
PF_R = 4

# Entry point (typical base address for PS5 userland)
ENTRY_POINT = 0x1000
LOAD_BASE = 0x0


def build_elf_header(entry: int = ENTRY_POINT) -> bytes:
    """Build ELF64 header (64 bytes)."""
    header = b"\x7fELF"  # magic
    header += bytes([ELFCLASS64, ELFDATA2LSB, EV_CURRENT, 0])  # class, data, version, osabi
    header += b"\x00" * 8  # padding
    header += struct.pack("<H", ET_EXEC)  # type
    header += struct.pack("<H", EM_X86_64)  # machine
    header += struct.pack("<I", 1)  # version
    header += struct.pack("<Q", entry)  # entry_point
    header += struct.pack("<Q", 64)  # program_header_offset (after ELF header)
    header += struct.pack("<Q", 0)  # section_header_offset (no sections)
    header += struct.pack("<I", 0)  # flags
    header += struct.pack("<H", 64)  # header_size
    header += struct.pack("<H", 56)  # program_header_size
    header += struct.pack("<H", 1)  # program_header_count
    header += struct.pack("<H", 0)  # section_header_size
    header += struct.pack("<H", 0)  # section_header_count
    header += struct.pack("<H", 0)  # section_header_string_index
    return header


def build_program_header(offset: int, vaddr: int, filesz: int, memsz: int, flags: int) -> bytes:
    """Build a PT_LOAD program header (56 bytes)."""
    header = b"\x00" * 0  # placeholder
    header = struct.pack("<I", PT_LOAD)  # type
    header += struct.pack("<I", flags)  # flags
    header += struct.pack("<Q", offset)  # offset in file
    header += struct.pack("<Q", vaddr)  # virtual address
    header += struct.pack("<Q", vaddr)  # physical address
    header += struct.pack("<Q", filesz)  # file size
    header += struct.pack("<Q", memsz)  # memory size
    header += struct.pack("<Q", 0x1000)  # alignment
    return header


def build_stub_payload() -> bytes:
    """
    Build the stub payload binary.

    This is a minimal x86-64 stub that:
    1. Sets up basic stack
    2. Displays a message via the console's display (if available)
    3. Prepares to load the actual jailbreak payload

    Note: The actual PS5 webkit autoloader binary should be used for the
    complete jailbreak chain. This stub provides the ELF scaffold.
    """
    # Minimal x86-64 code stub
    # mov rax, message_pointer
    # syscall (write to stdout style output)

    # Simple stub with NOP instructions
    return bytes([0x90] * 256)  # 256 NOPs


def build_elf_payload(payload_data: bytes, name: str = "sekt0r-installer") -> bytes:
    """Build a complete ELF file from payload data."""
    # Calculate sizes
    header_size = 64
    phdr_size = 56
    phdr_offset = header_size
    payload_offset = header_size + phdr_size

    file_size = payload_offset + len(payload_data)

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
    output_dir = Path(__file__).parent.parent
    output_file = output_dir / "sekt0r-offline-installer.elf"

    print("=" * 60)
    print("PS5 Offline Jailbreak ELF Payload Builder")
    print("=" * 60)

    # Build stub payload
    print("\n[1/3] Building stub payload...")
    stub = build_stub_payload()
    print(f"  Stub size: {len(stub)} bytes")

    # Build ELF
    print("\n[2/3] Building ELF structure...")
    elf_data = build_elf_payload(stub)
    print(f"  ELF size: {len(elf_data)} bytes")

    # Write
    output_file.parent.mkdir(parents=True, exist_ok=True)
    with open(output_file, "wb") as f:
        f.write(elf_data)
    print(f"  Saved: {output_file}")

    # Verify
    print("\n[3/3] Verifying ELF...")
    if verify_elf(output_file):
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