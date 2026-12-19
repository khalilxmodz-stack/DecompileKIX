# DecompileKIX

DecompileKIX is an Android reverse-engineering workspace. Each imported file gets an isolated project, the original is preserved in `input/`, and analysis engines write output under `output/`.

## Current features (0.4.1)

- Modern dark Jetpack Compose interface and Android document-picker import.
- Isolated project folder and persistent metadata for each imported file.
- Original input files are never modified by the analysis engines.
- On-device JADX decompilation for APK, DEX, AAB, APKS, XAPK, JAR and ZIP.
- ISO 9660 inspection and extraction, including SYSTEM.CNF / BOOT2 and IRX inventory.
- ELF32 / ELF64 metadata, segments, sections, symbols and CRC analysis.
- **Capstone native MIPS disassembler** for PlayStation 2 / Emotion Engine ELF executable regions.
- Compact Capstone MIPS libraries are built for `armeabi-v7a` and `arm64-v8a` (these are app CPU ABIs, not the ELF target architecture).

Workspace: `/storage/emulated/0/decompileKIX/FILES/`.

## Capstone Assembly disassembler

The project builds the official Capstone engine from the pinned upstream tag **6.0.0-Alpha11** using Android NDK and CMake. The native build enables only Capstone's MIPS backend and Capstone diet mode to keep the downloaded APK compact. A small JNI bridge exposes the C API to Kotlin. Capstone is built as a static library and linked into the app's `libkixcapstone.so`; no network access is required at runtime.

For a MIPS ELF / SO / IRX / PRX project, select **Disassemble to Assembly**. The in-app Assembly viewer supports full-file text search and paginated reading (250 rows per page), so large listings are not truncated to the small report preview. The Capstone button appears only for ELF files whose `e_machine` is MIPS (EM_MIPS). Non-MIPS ELF files still receive their normal metadata report. The engine:

- Reads ELF program headers and selects executable `PT_LOAD` segments (`PF_X`).
- Falls back to executable `SHF_EXECINSTR` sections if executable load segments are unavailable.
- Detects ELF class and endianness, then selects Capstone MIPS III with the matching byte order.
- Emits instruction addresses, original bytes, mnemonic and operands.
- Preserves unknown instructions / data as `.word` on MIPS or `.byte` on other architectures instead of silently dropping those bytes.
- Processes executable bytes in 64 KiB chunks and caps a single listing at 16 MiB to bound memory and processing time.
- Writes `output/elf/disassembly.asm` and `output/elf/disassembly-summary.txt`.

### PlayStation 2 / Emotion Engine focus

For ELF machine MIPS (EM_MIPS), DecompileKIX selects Capstone's MIPS III mode with the ELF's endianness. This is the generic MIPS baseline used to decode standard MIPS III instructions found in PS2-era executables.

The PS2 Emotion Engine R5900 also has custom multimedia (MMI) and COP2 / Vector Unit instruction encodings. These are not all part of generic MIPS III. When Capstone cannot decode such a word, DecompileKIX keeps the exact 32-bit word in the listing as `.word` and labels possible MMI / COP2-VU encodings. This release is therefore a focused MIPS/PS2 Assembly viewer, but it is **not yet a complete R5900-specific decoder for every MMI/VU opcode**. It does not execute code, rebuild a game, or turn Assembly into original C/C++ source.

### Output example

```text
; Architecture: MIPS III · PS2 / R5900 baseline
; Entry point: 0x00100000

0x0000000000100000  00 00 00 00              nop
0x0000000000100004  ...                      ...
```

The actual instructions and addresses depend on the user's ELF. Unknown words remain visible and are annotated rather than guessed.

## APK / DEX engine: JADX

JADX core and DEX input plugin 1.5.6 provide on-device decompilation of APK, DEX, AAB, APKS, XAPK, JAR and ZIP inputs. Output is under `output/jadx/sources/` and `output/jadx/resources/`. Decompilation produces approximate Java, not the original developer source.

## ISO 9660 engine

The ISO engine supports plain 2048-byte sector images and raw 2352-byte Mode 1 / Mode 2 Form 1 images. It reads the Primary Volume Descriptor, directory tree, `SYSTEM.CNF`, `BOOT2` and IRX names. It extracts data in bounded chunks to `output/iso9660/files/`, skips existing files and rejects unsafe paths / invalid extents. The report is `output/iso9660/analysis.txt`.

## ELF metadata engine

The ELF parser supports ELF32 / ELF64 and both byte orders. It parses load segments, section headers, string tables, `.symtab` and `.dynsym`, computes CRC-32 and a PCSX2-style CRC, and scans for IRX / console path references. Reports are under `output/elf/`.

## Native build

- Android Gradle Plugin 8.7.3
- Kotlin 2.0.21
- Gradle 8.9
- Java 17
- Android NDK 27.2.12479018
- CMake 3.22.1
- Capstone 6.0.0-Alpha11 (pinned upstream tag; MIPS backend enabled)
- Jetpack Compose + JNI

GitHub Actions installs the required NDK/CMake versions, builds ARM32 and ARM64 ABIs, assembles the debug APK and uploads `DecompileKIX-debug`.

## Storage permission

On Android 11 or newer, the app asks the user to enable **All files access** before creating the workspace. This is a powerful permission and should only be enabled when the user wants DecompileKIX to manage its workspace.

## Third-party notices

- [Capstone](https://github.com/capstone-engine/capstone), BSD 3-Clause License. It is built from source at the pinned tag; see the upstream `LICENSES/LICENSE_BSD_3_CLAUSE.txt`.
- [JADX](https://github.com/skylot/jadx), Apache-2.0.
- [JADX Android library example](https://github.com/jadx-decompiler/jadx-lib-android-example).
- [Jakeschincariol/console-skill](https://github.com/Jakeschincariol/console-skill), used as a workflow / format-analysis reference for ISO 9660 and ELF.

No game ISO, ELF, BIOS, commercial game data or third-party APK sample is bundled in this repository.
