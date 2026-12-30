"""Tests for the ELF payload builder and verification."""
import struct
import hashlib
from pathlib import Path

import pytest

# ELF constants
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1


def test_elf_magic():
    """Verify the ELF file has correct magic bytes."""
    elf_path = Path(__file__).parent.parent / "payloads" / "sekt0r-webpack" / "webkit-autoloader-installer.elf"

    if not elf_path.exists():
        pytest.skip("ELF payload not yet generated")

    with open(elf_path, "rb") as f:
        data = f.read()

    assert data[:4] == ELF_MAGIC, "Invalid ELF magic bytes"


def test_elf_header_structure():
    """Verify ELF header fields are correct."""
    elf_path = Path(__file__).parent.parent / "payloads" / "sekt0r-webpack" / "webkit-autoloader-installer.elf"

    if not elf_path.exists():
        pytest.skip("ELF payload not yet generated")

    with open(elf_path, "rb") as f:
        data = f.read()

    # Check ELF class (64-bit)
    assert data[4] == ELFCLASS64, "Expected ELFCLASS64"

    # Check endianness (little-endian)
    assert data[5] == ELFDATA2LSB, "Expected little-endian"

    # Check ELF type (executable)
    e_type = struct.unpack("<H", data[16:18])[0]
    assert e_type == 2, "Expected ET_EXEC"

    # Check machine type (x86-64)
    e_machine = struct.unpack("<H", data[18:20])[0]
    assert e_machine == 62, "Expected EM_X86_64"


def test_elf_program_header():
    """Verify program header structure."""
    elf_path = Path(__file__).parent.parent / "payloads" / "sekt0r-webpack" / "webkit-autoloader-installer.elf"

    if not elf_path.exists():
        pytest.skip("ELF payload not yet generated")

    with open(elf_path, "rb") as f:
        data = f.read()

    # Program header offset should be 64 (after ELF header)
    e_phoff = struct.unpack("<Q", data[32:40])[0]
    assert e_phoff == 64, f"Expected phoff=64, got {e_phoff}"

    # Program header count
    e_phnum = struct.unpack("<H", data[56:58])[0]
    assert e_phnum == 1, "Expected 1 program header"

    # PT_LOAD segment
    p_type = struct.unpack("<I", data[64:68])[0]
    assert p_type == 1, "Expected PT_LOAD"


def test_elf_sha256():
    """Verify the ELF has expected SHA-256 hash."""
    elf_path = Path(__file__).parent.parent / "payloads" / "sekt0r-webpack" / "webkit-autoloader-installer.elf"

    if not elf_path.exists():
        pytest.skip("ELF payload not yet generated")

    with open(elf_path, "rb") as f:
        data = f.read()

    sha256 = hashlib.sha256(data).hexdigest()
    expected = "8a909a54193377a747821ea3de9b619e5ef734f49e3ac92870e7342798845d70"

    assert sha256 == expected, f"SHA-256 mismatch: {sha256} != {expected}"


def test_elf_payload_upload_validation():
    """Test that the ELF passes the payload manager's validation."""
    elf_path = Path(__file__).parent.parent / "payloads" / "sekt0r-webpack" / "webkit-autoloader-installer.elf"

    if not elf_path.exists():
        pytest.skip("ELF payload not yet generated")

    with open(elf_path, "rb") as f:
        data = f.read()

    # Validate ELF magic
    assert data[:4] == b"\x7fELF", "ELF magic validation failed"

    # Validate file size is reasonable
    assert len(data) > 64, "ELF too small"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])