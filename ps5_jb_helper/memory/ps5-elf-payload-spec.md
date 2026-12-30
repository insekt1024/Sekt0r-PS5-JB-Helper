# PS5 ELF Payload Specification for Offline Jailbreak

## Goal
Create an ELF payload that can be installed on a PS5 console and run via the User's Guide WebKit autoloader method, achieving the Sekt0r offline jailbreak.

## Background
The PS5 WebKit autoloader loads ELF payloads hosted on a local server. When run on the console:
1. The autoloader.js fetches the ELF from the served URL
2. The ELF is streamed to elfldr (ELF loader) on port 9021
3. The payload executes in kernel/userland context

## Payload Structure
The ELF payload needs:
1. **ELF Header** - Standard ELF64 header for PlayStation
2. **Program Headers** - Load segments for the console
3. **Payload Data** - The actual jailbreak code

## ELF Header for PS5
- EI_CLASS: ELFCLASS64 (2)
- EI_DATA: ELFDATA2LSB (1)
- e_machine: EM_X86_64 (62) for userland payloads
- e_type: ET_EXEC (2) or ET_DYN (3)

## Payload Design
The payload will be a stub loader that:
1. Connects to the local PS5 FTP server
2. Downloads/extracts the actual jailbreak payload chain
3. Executes the chainloader

## Files to Generate
1. `sekt0r-offline-installer.elf` - Main installer ELF
2. Supporting documentation for manual installation

## Implementation Approach
Since PS5 payloads are typically compiled C code, we'll create:
1. A Python-based ELF binary generator that produces a valid ELF file
2. The ELF will contain a minimal loader stub
3. Documentation for manual installation via USB if needed