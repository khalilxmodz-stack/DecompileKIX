# DecompileKIX

DecompileKIX is an Android reverse-engineering workspace. Each imported file gets an isolated project, the original is preserved in `input/`, and analysis engines write output under `output/`.

## Current features (0.9.5)

- Modern dark Jetpack Compose interface and Android document-picker import.
- Isolated project folder and persistent metadata for each imported file.
- Original input files are never modified by the analysis engines.
- On-device JADX decompilation for APK, DEX, AAB, APKS, XAPK, JAR and ZIP.
- ISO 9660 inspection and extraction, including SYSTEM.CNF / BOOT2 and IRX inventory.
- ELF32 / ELF64 metadata, segments, sections, symbols and CRC analysis.
- **PS2 VU Micro Mode**: VIF MPG candidate extraction, paired Upper/Lower VU disassembly and retained raw microprogram binaries. It is skipped automatically for discs containing a PS-X EXE; the VU action is hidden for detected PS1 projects.
- **NES iNES / NES 2.0**: mapper-aware PRG tracing (NROM, CNROM, UxROM, MMC1, MMC3, AxROM), joined abstract states, official-opcode-only reachability by default, interleaved/split/relative jump-table candidate recovery, conservative if/else and loop structuring, direct C register/flag expressions, automatic RAM role candidates, Capstone MOS65XX audit, radare2/libr script export, and palette-neutral CHR 2bpp PNG tile atlases.
- **PlayStation 1 PS-X EXE**: PC0/GP0/T_ADDR/T_SIZE analysis, PC0-led R3000A/MIPS-I control flow, branch-delay-slot-aware traversal, corrected COP0/COP load-store decoding, named GTE commands, stronger function discovery and function/call-graph reports. Assembly has local branch labels and the C lift preserves key R3000 branch/link/delay-slot ordering.
- **PsyQ naming**: optional wildcard-aware signatures read from the project input/psyq-signatures folder. Top-level routine names and optional labels are matched; no third-party signature corpus is bundled.
- **PS1 disc boot flow**: ISO/BIN/CUE with 2048-byte or raw 2352-byte sectors, SYSTEM.CNF BOOT resolution, automatic boot executable priority, PS1/PS2 scanner separation and separate labels for additional executable/overlay candidates.
- Compact Capstone MIPS + MOS65XX native libraries are built for `armeabi-v7a` and `arm64-v8a` (these are app CPU ABIs, not the ELF target architecture).

Workspace: `/storage/emulated/0/decompileKIX/FILES/`.

### NES analysis improvements (0.9.5)

The 6502 control-flow engine now accepts only the 151 official NMOS 6502 opcode bytes by default. This is based on opcode values rather than mnemonic names, so official NOP ($EA) remains valid while unofficial NOP encodings, SAX, AHX, LAX, and other undocumented opcodes stop the current path. Each stopped path is recorded in nes-suspicious-code.txt with its physical bank, CPU address and reason. This intentionally trades some reachability for fewer false code paths. Certain commercial NES titles do intentionally use undocumented opcodes; those ROMs may need an explicit opt-in policy later.

Indirect dispatcher recovery now tries little-endian 16-bit target tables, paired low/high byte arrays indexed by the same X/Y register, small relative-byte tables, RTS target-minus-one addresses and bank-local pointer forms. Candidate targets must decode through a plausible run of official instructions before they are added to the control-flow graph. Two distinct destinations are sufficient to form a candidate table. Interleaved word tables use a case stride of two when emitted as an X/Y switch. All recovered edges remain heuristic and are identified as candidate cases; the report can still show zero where the ROM's dispatch pattern is not recognized.

nes-structured-pseudocode.c now attempts conservative single-entry if/else diamonds even in functions without loops. Simple memory-polling loops, such as a single load followed by BPL/BMI/BEQ/BNE, can be emitted as a direct C while condition that performs the read and keeps the destination CPU register. Natural loops that do not match this safe pattern remain do/while. Irreducible flow and unproven indirect branches may still require goto; nes-structured-report.txt reports if/else conditions, else blocks, loops and remaining gotos separately.

The C lift no longer calls instruction-emulation helpers such as nes_set_nz, nes_adc, nes_compare or nes_branch_taken. It emits register assignments, arithmetic, shifts, status-flag masks, comparisons and branch predicates directly in C. The external nes_read8 / nes_write8 hooks remain for memory and hardware-bus access; this is still reconstructed pseudo-C, not recovered original game source.

RAM role inference now uses repeated access evidence (writes, increments/decrements, comparisons, masks, indexing and pointer use) and gives candidates AUTO_HIGH, AUTO_MEDIUM or AUTO_LOW labels. The report no longer collapses most addresses into an undifferentiated UNCLASSIFIED label: addresses without enough evidence are shown as RAM_BYTE_CANDIDATE / NOT_INFERRED. The $0770 and $0774 names remain clearly marked ANALYST_HINT; they are not counted as automatic inference. Project overrides still take precedence.

Capstone 6.0.0-Alpha11 is built with both MIPS and MOS65XX/6502 support. On a 64-bit Android process, nes-capstone-audit.txt compares Capstone's linear-sweep instruction boundaries and bytes against the mapper-aware reachable list. It never promotes a linear-sweep result to reachable code. The MOS65XX cross-check is currently skipped on 32-bit processes until the pinned version is runtime-validated on ARMv7; the internal NES decoder remains active on ARM32.

The radare2 integration exports nes-radare2-analysis.r2 plus nes-radare2-import.txt. Open the extracted PRG image with: r2 -i nes-radare2-analysis.r2 prg-rom.bin in an external radare2 installation. The script imports DecompileKIX's known physical PRG offsets and function starts, and deliberately avoids a global aaa sweep so data bytes are not blindly promoted to code. This is script-level libr interoperability, not a bundled radare2/libr binary. Capstone is BSD-licensed; radare2 core is primarily LGPLv3 and its plugins may have different licenses. See THIRD_PARTY_NOTICES.md.

The NES checkpoint schema has been increased so the first 0.9.5 analysis rebuilds the ROM instead of reusing older jump-table/opcode results.


### NES analysis improvements (0.9.4)

The NES pass now joins abstract states that reach the same physical PC, mapper state and modeled return-stack context. Conflicting A/X/Y and RAM constants are widened to unknown instead of multiplying many equivalent paths. The per-function state ceiling is also raised; a ceiling warning is still reported when a path genuinely exceeds the bound.

Indirect dispatch recovery scans indexed PRG references near unresolved indirect JMP / RTS sites. It tests little-endian word tables and paired low/high byte tables, and follows only candidates with multiple distinct executable-looking targets. Recovered case edges are labeled as **heuristic candidates**: the index base, mapper state and runtime case range must still be verified against the ROM or an execution trace. Unsupported or unproven paths remain unresolved rather than being silently treated as confirmed code.

The original `nes-pseudocode.c` remains the instruction-oriented C lift for traceability. A separate `nes-structured-pseudocode.c` reconstructs conservative, single-entry backward loops as `do/while` and uses switch-like output for recovered X/Y indexed dispatches when possible. Irreducible control flow can still need `goto`; this is not recovery of the original game's C source. `nes-structured-report.txt` records how many loops were recognized and how many explicit gotos remain.

Counts now distinguish unique physical instructions from function-local instruction references. `nes-data-map.txt` reports a union of code, referenced-data, ASCII and pointer-table candidate bytes, the remaining unclassified bytes, and approximate classified coverage. Candidate categories can overlap or contain false positives; this is not a claim that every classified byte is definitely code or data.

The game-RAM map includes clearly marked analyst hints for `$0770` (game mode) and `$0774` (frame-related state). For a particular ROM, place an override file at `input/nes-symbols.json`:

```json
{
  "symbols": [
    {
      "address": "0x0770",
      "name": "GAME_MODE",
      "description": "Main game state"
    },
    {
      "address": "0x0774",
      "name": "FRAME_STATE",
      "description": "Frame-related state"
    }
  ]
}
```

Overrides are names to aid analysis, not proof of type or meaning. `nes-ram-inference.txt` also summarizes read/write patterns and basic role candidates.

For CHR-ROM cartridges, `nes-chr-tiles/` contains 16×16 tile PNG atlas pages (256 8×8 tiles per page, up to the preview cap), and `nes-chr-tiles-index.txt` describes them. Pixel values are palette-neutral 2bpp grayscale levels. The original `chr-rom.bin` is retained. Final colors, sprite/background palettes, nametables, attribute tables and live CHR-RAM contents are not reconstructed by this static preview.

## PS2 VU Micro Mode extraction

The scanner searches raw PS2 ELF/disc files and extracted disc contents for VIF `MPG` (0x4A) upload candidates. It reads the following NUM × 8-byte microinstruction payload (NUM=0 means 256), retains each accepted payload as a raw `.bin`, and emits paired Upper/Lower VU Assembly in `output/ps2-vu/`. VIF0 versus VIF1 routing is marked unresolved when the DMA/VIF context is unavailable. Candidate scoring is heuristic; this is not a complete DMA-chain emulator and unknown opcodes remain raw.

## NES mapper-aware control-flow, data map and C output (0.9.0)

The NES analyzer starts at NMI/RESET/IRQ vectors and tracks an abstract 6502 state through branches and calls. PRG windows are resolved through mapper registers rather than by cloning a $8000-$BFFF target into every bank.

- NROM and CNROM use fixed PRG mapping.
- UxROM / Mapper 2 tracks the switchable 16 KiB bank at $8000-$BFFF and the fixed upper bank at $C000-$FFFF.
- MMC1 tracks serial control/PRG register writes and its four PRG modes.
- MMC3 tracks R6/R7 plus PRG mode at 8 KiB granularity.
- AxROM tracks 32 KiB bank selection.
- Unsupported mapper models are left unresolved instead of producing duplicate speculative functions. Indexed or unknown-value mapper writes are also treated conservatively.

Known-RAM and mapped-ROM pointer reads can resolve indirect JMPs. The analyzer also attempts the common push-address / RTS trampoline when both stack bytes are statically known. These are bounded abstract interpretations, not a full NES CPU or mapper emulator. Dynamic code, unknown register values, self-modifying code, interrupts and complex jump tables can still be unresolved.

The code/data report distinguishes REACHABLE_CODE, REFERENCED_DATA_CANDIDATE, ASCII_TEXT_CANDIDATE, possible pointer tables, and UNREACHED_UNKNOWN. Text and pointer-table classifications are heuristics; unknown bytes are never silently declared to be data. CHR-ROM and extracted assets remain binary data and are not fed into the 6502 decoder.

The annotated nes-prg-disassembly.asm marks reachable code and referenced-data candidates. The first unannotated listing is preserved as nes-prg-disassembly.raw.asm. Split bank Assembly remains available in nes-asm-parts/.

Structured output includes nes-function-report.txt, nes-control-flow.txt, nes-call-graph.txt, nes-bank-switches.txt, nes-data-map.txt, nes-control-flow.json, and nes-symbol-map.txt. PPU/APU registers use documented names such as NES_PPUSTATUS and NES_APU_STATUS; referenced zero-page/RAM addresses get address-based aliases such as NES_RAM_0324 without claiming to know their game-specific meaning.

The C output is reorganized around detected functions and basic blocks. nes-pseudocode.h holds one shared set of declarations and inline 6502 helpers; nes-pseudocode.c, nes-pseudocode-bank-XX.c, and nes-functions/ provide whole-program, per-bank and per-function views. Common arithmetic, bitwise, compare, shift, stack and flag operations are emitted as direct C expressions/helpers rather than string-dispatched ALU calls. Normal fall-through no longer emits a goto to the immediately following instruction. Unofficial or unsupported opcodes remain explicitly marked and retain their original Assembly bytes. The output is still an instruction-level C lift, not the original Contra source or a complete, standalone emulator.

## PlayStation 1 / R3000A analyzer

A PS-X EXE uses its 0x800-byte header directly: PC0 (initial PC), GP0 (initial GP), T_ADDR (load address), T_SIZE (payload size), BSS and stack fields are reported in psx-header.txt. Control-flow traversal begins at PC0 rather than treating every aligned word as confirmed code.

The PS1 decoder uses fixed four-byte little-endian MIPS-I/R3000A words. It decodes the common integer, branch, load/store, COP0 and COP2/GTE families; COP0 TLB operations are named, and GTE commands include RTPS, RTPT, NCLIP, MVMVA, AVSZ3/4, GPF and GPL. The R3000 delay slot is retained in the control-flow graph and C output. The C lift evaluates conditional branch predicates and samples indirect jump/call targets before executing the delay-slot instruction, and writes JAL/JALR link registers before the slot.

Function roots come from PS-X EXE PC0, direct JAL targets and matched PsyQ signatures. A bounded prologue scan proposes additional unreferenced functions only when it sees a valid negative stack allocation and an RA save inside the frame; these remain explicitly identified as heuristic candidates. Full and function Assembly listings include local labels at recovered branch targets. The filename cross-reference pass recognizes immediate-built string pointers and some GP-relative pointer-table loads to find executable, overlay and data-file references. These references plus direct calls produce overlay/load candidates, not proof of runtime file reads.

Outputs include psx-disassembly.asm (reachable words, delay slots and unverified aligned words are distinguished), psx-reachable-assembly.asm, psx-functions/, psx-pseudocode.c, psx-pseudocode.h, psx-call-graph.txt, psx-function-report.txt, psx-control-flow.json, psx-psyq-symbols.txt and psx-overlay-events.txt. The C output is a structured instruction-level lift with explicit CPU-register helpers, not recovered original C source. Variable names, structures, types, comments, high-level loops and complete game logic cannot in general be recovered from raw machine code alone. The generated C also references helper functions for memory, COP0, GTE, exceptions and external calls; it is not a standalone emulator.

### PsyQ signature packs

The matcher accepts JSON files in the project input/psyq-signatures folder. Each record has a top-level routine name, a sig or signature byte-pattern string with ?? wildcard bytes, and optional labels entries containing name and offset. Top-level routine names are applied to the matched function start even when labels is omitted. The app resolves this folder from both directly imported PS-X EXE files and EXE files extracted from an ISO. Place only a signature pack you are authorized to use there. No PsyQ signature database is bundled because the referenced community corpus has no explicit license in its repository metadata. Without a pack, routines still receive address-based names such as sub_80012345.

### ISO/BIN/CUE and PS1 BOOT

The ISO reader supports plain 2048-byte sectors and raw 2352-byte sectors (Mode 1 user data at offset 16; Mode 2 Form 1 at offset 24). For raw images, directory and file extents are read as logical 2048-byte data blocks while skipping each sector's raw header/subheader; this is essential when files span multiple sectors. CUE sheets resolve their data FILE, TRACK mode and INDEX 01 start offset.

When SYSTEM.CNF contains the BOOT executable path, the extracted executable is prioritized as the main program and receives the MAIN/GREEN source label. Other PS-X EXE files found on the disc are analyzed separately as additional executable / overlay candidates and receive the OVERLAY/ORANGE label. A disc with an extracted PS-X EXE is marked as PS1 and the PS2 VU scanner is not launched; the PS2 VU action is hidden for that project. Discs with no PS-X EXE remain eligible for the PS2 VU workflow.

The overlay report includes signature-identified loader calls where available, embedded file names, constant-propagated pointers and some GP-relative pointer-table references. A filename-plus-call match is only a heuristic. Headerless overlay data remains a candidate until its actual load address can be proven from code or metadata.

PS2 MIPS ELF disassembly also produces `disassembly-pseudocode.c`. These outputs remain instruction-level lifts, not recovery of original C/C++ source or proprietary game structures.

## Compact sharing

The project screen can create and share `output/analysis-share.zip`. It includes text reports, Assembly and pseudo-C while excluding ROM/ISO/ELF inputs and extracted binary assets, making analysis results practical to attach without sending the original game image.

## Capstone Assembly disassembler

The project builds the official Capstone engine from the pinned upstream tag **6.0.0-Alpha11** using Android NDK and CMake. Only Capstone's MIPS backend is enabled. A JNI bridge exposes the engine to Kotlin, and Capstone is linked into `libkixcapstone.so`; no network access is required at runtime. For PS2 ELF files, a dedicated R5900 decoder is layered over Capstone because generic MIPS decoding does not cover all Emotion Engine instructions.

For a MIPS ELF / SO / IRX / PRX project, select **Disassemble to Assembly**. The in-app Assembly viewer supports full-file text search and paginated reading (250 rows per page), so large listings are not truncated to the small report preview. The Capstone button appears only for ELF files whose `e_machine` is MIPS (EM_MIPS). Non-MIPS ELF files still receive their normal metadata report. The engine:

- Reads ELF program headers and selects executable `PT_LOAD` segments (`PF_X`).
- Falls back to executable `SHF_EXECINSTR` sections if executable load segments are unavailable.
- Detects ELF class and endianness, then selects Capstone MIPS III with the matching byte order.
- Uses the R5900 decoder for PS2-specific opcodes, and Capstone as the baseline fallback for standard MIPS instructions.
- Emits instruction addresses, original bytes, mnemonic and operands.
- Preserves unknown/data encodings as `.word` rather than silently dropping or guessing instructions.
- Processes executable bytes in 64 KiB chunks and caps a single listing at 16 MiB to bound memory and processing time.
- Writes `output/elf/disassembly.asm` and `output/elf/disassembly-summary.txt`.

### PlayStation 2 / Emotion Engine focus

For ELF machine MIPS (EM_MIPS), DecompileKIX combines the Capstone MIPS III backend with a PS2-aware R5900 instruction decoder. The R5900 decoder covers:

- Core MIPS III instructions and PS2-specific LQ/SQ operations.
- MMI, MMI0, MMI1, MMI2 and MMI3 packed integer operations.
- Secondary HI1/LO1 arithmetic and transfer instructions.
- PS2 COP0 and single-precision COP1 operations.
- COP2 transfers and VU0 macro-mode instructions, including upper/lower arithmetic, integer, branch and conversion forms.
- Branch and jump target calculation, register names, immediate values and VU lane suffixes.

The instruction tables and decoding approach are adapted from [vs-sr-dev/ps2kit](https://github.com/vs-sr-dev/ps2kit) (MIT). That upstream project documents a comparison of its R5900 output against Ghidra over 307,646 instructions from one game; DecompileKIX has not yet run that same independent comparison on-device.

**Coverage note:** VU extraction targets visible VIF MPG payloads. It does not reconstruct every DMA chain or unpack compressed containers; ambiguous VU0/VU1 routing is explicitly marked. This decoder covers VU0 macro-mode instructions embedded in the EE ELF code. Unknown/reserved encodings remain as raw `.word` entries. It does not execute code, rebuild a game, or convert machine code into original C/C++ source.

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

The ISO engine supports plain 2048-byte sector images, raw 2352-byte Mode 1 / Mode 2 Form 1 images, and CUE sheets that reference a data track. It reads the Primary Volume Descriptor, directory tree, `SYSTEM.CNF`, `BOOT` / `BOOT2` and IRX names. File extraction observes the 2352-byte sector stride and skips raw sector headers between logical data blocks. It extracts data in bounded chunks to `output/iso9660/files/`, skips existing files and rejects unsafe paths / invalid extents. The report is `output/iso9660/analysis.txt`; the resolved console boot path is in `boot-entry.txt`.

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
- PS2 R5900 decode tables adapted from ps2kit (MIT)
- Jetpack Compose + JNI

GitHub Actions installs the required NDK/CMake versions, builds ARM32 and ARM64 ABIs, assembles the debug APK and uploads `DecompileKIX-debug`.

## Storage permission

On Android 11 or newer, the app asks the user to enable **All files access** before creating the workspace. This is a powerful permission and should only be enabled when the user wants DecompileKIX to manage its workspace.

## Third-party notices

- [Capstone](https://github.com/capstone-engine/capstone), BSD 3-Clause License. It is built from source at the pinned tag; see the upstream `LICENSES/LICENSE_BSD_3_CLAUSE.txt`.
- [JADX](https://github.com/skylot/jadx), Apache-2.0.
- [JADX Android library example](https://github.com/jadx-decompiler/jadx-lib-android-example).
- [Jakeschincariol/console-skill](https://github.com/Jakeschincariol/console-skill), used as a workflow / format-analysis reference for ISO 9660 and ELF.
- [vs-sr-dev/ps2kit](https://github.com/vs-sr-dev/ps2kit), MIT-licensed R5900 and VU0 macro instruction tables adapted for PS2-specific decoding.

No game ISO, ELF, BIOS, commercial game data or third-party APK sample is bundled in this repository.
