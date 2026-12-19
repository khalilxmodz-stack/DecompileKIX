# DecompileKIX

DecompileKIX is an Android reverse-engineering workspace. Each imported file gets an isolated project, the original is preserved in `input/`, and engines write their results under `output/`.

## Current features (0.3.0)

- Modern dark Jetpack Compose interface and Android document-picker import.
- Separate project folder and persistent metadata for every imported file.
- Original input files are never modified by the analysis engines.
- Workspace path: `/storage/emulated/0/decompileKIX/FILES/`.
- On-device JADX decompilation for APK, DEX, AAB, APKS, XAPK, JAR and ZIP.
- ISO 9660 inspection and extraction for plain 2048-byte images and raw 2352-byte Mode 1 / Mode 2 Form 1 images.
- ELF32 and ELF64 analysis in little-endian and big-endian formats.

## APK / DEX engine: JADX

The app integrates JADX core and its DEX input plugin (JADX 1.5.6). Choose **Decompile to Java** to create approximate Java source and extract readable resources.

Output:

```text
FILES/<Project>/
├── input/
│   └── original-file.apk
└── output/
    └── jadx/
        ├── sources/
        └── resources/
```

The engine uses one worker thread, disables the optional code cache and avoids loading the optional class-set tree to reduce memory use on phones. Generated Java can be previewed in the app. Decompiled code is an approximation, not the developer's original source; JADX does not reconstruct native C/C++ source.

## ISO 9660 engine

Choose **Inspect & extract ISO** for an ISO, IMG or supported BIN project.

Implemented features:

- Detects plain 2048-byte sectors and raw 2352-byte Mode 1 / Mode 2 Form 1 data offsets.
- Reads the Primary Volume Descriptor, volume/system IDs, logical block size, volume length and expected image completeness.
- Recursively parses the directory tree with depth and entry safety limits.
- Handles multi-extent file records and checks extents against the image length before extraction.
- Reads `SYSTEM.CNF`, identifies the `BOOT2` path and checks whether the named boot ELF exists on the disc.
- Inventories `.IRX` files.
- Extracts files in bounded chunks. Existing files are skipped rather than overwritten; unsafe paths and invalid extents are rejected.
- Writes `output/iso9660/analysis.txt` and extracts files under `output/iso9660/files/`.

The ISO image itself remains unchanged. This is an ISO 9660 data-track reader; it does not emulate a console or decode proprietary game assets.

## ELF engine

Choose **Analyze ELF file** for ELF, SO, IRX, PRX or object-file projects.

Implemented features:

- Validates the ELF magic and parses ELF32 / ELF64.
- Supports little-endian and big-endian fields.
- Identifies executable type and common architectures including x86, x86-64, ARM, AArch64, MIPS, PowerPC and RISC-V.
- Parses program headers / load segments and section headers, with file-bound checks and limits.
- Resolves section names through the section-name string table.
- Parses `.symtab` and `.dynsym` symbol entries and their linked string tables.
- Computes standard CRC-32 and the PCSX2-style CRC (XOR of little-endian 32-bit words), useful when inspecting PS2 ELF files.
- Scans embedded ASCII strings for IRX module names and console paths such as `rom0:` and `cdrom0:`.
- Writes `analysis.txt`, `segments.txt`, `sections.txt`, `symbols.txt` and `references.txt` under `output/elf/`.

This release is a metadata / symbol / reference analyzer. It does **not** yet disassemble machine instructions, generate pseudocode, or recover original C/C++ source. A stripped ELF may have no symbol table; in that case the report says so rather than inventing symbols.

## Storage layout

```text
FILES/<Project>/
├── .project.json
├── input/
│   └── original-file
└── output/
    ├── jadx/
    │   ├── sources/
    │   └── resources/
    ├── iso9660/
    │   ├── analysis.txt
    │   └── files/
    └── elf/
        ├── analysis.txt
        ├── segments.txt
        ├── sections.txt
        ├── symbols.txt
        └── references.txt
```

## Build

GitHub Actions builds a debug APK on pushes to `main` and uploads it as `DecompileKIX-debug`.

- Android Gradle Plugin 8.7.3
- Kotlin 2.0.21
- Gradle 8.9
- Java 17
- Jetpack Compose
- JADX core and DEX input 1.5.6

## Storage permission

To create the shared workspace on Android 11 or newer, the app asks the user to enable **All files access** in Android settings. The workspace is created after permission is granted. This is a powerful permission and should only be enabled when the user wants DecompileKIX to manage files there.

## Reference and credits

- [JADX](https://github.com/skylot/jadx) (Apache-2.0), used as the APK/DEX-to-Java library.
- [JADX Android library example](https://github.com/jadx-decompiler/jadx-lib-android-example), used as the on-device integration reference.
- [Jakeschincariol/console-skill](https://github.com/Jakeschincariol/console-skill), used as a workflow and format-analysis reference for ISO 9660, SYSTEM.CNF, boot ELF, load segments, CRCs and IRX references.

DecompileKIX is a separate Android application. No copyrighted game disc images, extracted game data, third-party APK samples or commercial console files are bundled in this repository.
