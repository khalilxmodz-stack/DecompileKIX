package com.kix.decompile
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.io.BufferedOutputStream
import java.io.FileInputStream
import java.io.Serializable
import java.io.ObjectInputStream
import java.io.ObjectOutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import java.util.Locale

/** NES iNES/NES 2.0 and PlayStation PS-X EXE read-only analyzer. */
internal object ConsoleRomAnalyzer {
    private const val HEADER = 16
    private const val TRAINER = 512
    private const val PSX_HEADER = 0x800
    private const val MAX_ASM = 16 * 1024 * 1024
    private data class Op(val name: String, val mode: String)

    // Full 6502 opcode matrix; unofficial names are marked in output.
    private val rows = listOf(
        "BRK:imp ORA:indx KIL:imp SLO:indx NOP:zp ORA:zp ASL:zp SLO:zp PHP:imp ORA:imm ASL:acc ANC:imm NOP:abs ORA:abs ASL:abs SLO:abs",
        "BPL:rel ORA:indy KIL:imp SLO:indy NOP:zpx ORA:zpx ASL:zpx SLO:zpx CLC:imp ORA:aby NOP:imp SLO:aby NOP:abx ORA:abx ASL:abx SLO:abx",
        "JSR:abs AND:indx KIL:imp RLA:indx BIT:zp AND:zp ROL:zp RLA:zp PLP:imp AND:imm ROL:acc ANC:imm BIT:abs AND:abs ROL:abs RLA:abs",
        "BMI:rel AND:indy KIL:imp RLA:indy NOP:zpx AND:zpx ROL:zpx RLA:zpx SEC:imp AND:aby NOP:imp RLA:aby NOP:abx AND:abx ROL:abx RLA:abx",
        "RTI:imp EOR:indx KIL:imp SRE:indx NOP:zp EOR:zp LSR:zp SRE:zp PHA:imp EOR:imm LSR:acc ALR:imm JMP:abs EOR:abs LSR:abs SRE:abs",
        "BVC:rel EOR:indy KIL:imp SRE:indy NOP:zpx EOR:zpx LSR:zpx SRE:zpx CLI:imp EOR:aby NOP:imp SRE:aby NOP:abx EOR:abx LSR:abx SRE:abx",
        "RTS:imp ADC:indx KIL:imp RRA:indx NOP:zp ADC:zp ROR:zp RRA:zp PLA:imp ADC:imm ROR:acc ARR:imm JMP:ind ADC:abs ROR:abs RRA:abs",
        "BVS:rel ADC:indy KIL:imp RRA:indy NOP:zpx ADC:zpx ROR:zpx RRA:zpx SEI:imp ADC:aby NOP:imp RRA:aby NOP:abx ADC:abx ROR:abx RRA:abx",
        "NOP:imm STA:indx NOP:imm SAX:indx STY:zp STA:zp STX:zp SAX:zp DEY:imp NOP:imm TXA:imp XAA:imm STY:abs STA:abs STX:abs SAX:abs",
        "BCC:rel STA:indy KIL:imp AHX:indy STY:zpx STA:zpx STX:zpy SAX:zpy TYA:imp STA:aby TXS:imp TAS:aby SHY:abx STA:abx SHX:aby AHX:aby",
        "LDY:imm LDA:indx LDX:imm LAX:indx LDY:zp LDA:zp LDX:zp LAX:zp TAY:imp LDA:imm TAX:imp LAX:imm LDY:abs LDA:abs LDX:abs LAX:abs",
        "BCS:rel LDA:indy KIL:imp LAX:indy LDY:zpx LDA:zpx LDX:zpy LAX:zpy CLV:imp LDA:aby TSX:imp LAS:aby LDY:abx LDA:abx LDX:aby LAX:aby",
        "CPY:imm CMP:indx NOP:imm DCP:indx CPY:zp CMP:zp DEC:zp DCP:zp INY:imp CMP:imm DEX:imp AXS:imm CPY:abs CMP:abs DEC:abs DCP:abs",
        "BNE:rel CMP:indy KIL:imp DCP:indy NOP:zpx CMP:zpx DEC:zpx DCP:zpx CLD:imp CMP:aby NOP:imp DCP:aby NOP:abx CMP:abx DEC:abx DCP:abx",
        "CPX:imm SBC:indx NOP:imm ISC:indx CPX:zp SBC:zp INC:zp ISC:zp INX:imp SBC:imm NOP:imp SBC:imm CPX:abs SBC:abs INC:abs ISC:abs",
        "BEQ:rel SBC:indy KIL:imp ISC:indy NOP:zpx SBC:zpx INC:zpx ISC:zpx SED:imp SBC:aby NOP:imp ISC:aby NOP:abx SBC:abx INC:abx ISC:abx"
    )
    private val ops = rows.flatMap { r -> r.split(' ').map {
        val p = it.split(':'); Op(p[0], p[1])
    } }
    internal fun modeForOpcode(opcode: Int): String = ops.getOrNull(opcode and 0xFF)?.mode ?: "imp"

    internal fun opcodeName(opcode: Int): String =
        ops.getOrNull(opcode and 0xFF)?.name ?: "???"

    internal fun opcodeMode(opcode: Int): String =
        ops.getOrNull(opcode and 0xFF)?.mode ?: "imp"

    internal fun instructionLength(mode: String): Int = when (mode) {
        "imp", "acc" -> 1
        "imm", "zp", "zpx", "zpy", "indx", "indy", "rel" -> 2
        else -> 3
    }

    internal fun formatOperand(mode: String, lo: Int, hi: Int, pc: Int): String =
        operand(mode, lo, hi, pc)


    private val unofficial = setOf("KIL","SLO","RLA","SRE","RRA","SAX","ANC","ALR","ARR","XAA","AHX","TAS","SHY","SHX","LAX","LAS","DCP","AXS","ISC")

    // The NMOS 6502 official instruction map. Unofficial NOP variants are excluded too,
    // because mnemonic-only filtering cannot distinguish them from the official $EA NOP.
    private val official6502Opcodes = setOf(
        0x00,0x01,0x05,0x06,0x08,0x09,0x0A,0x0D,0x0E,
        0x10,0x11,0x15,0x16,0x18,0x19,0x1D,0x1E,
        0x20,0x21,0x24,0x25,0x26,0x28,0x29,0x2A,0x2C,0x2D,0x2E,
        0x30,0x31,0x35,0x36,0x38,0x39,0x3D,0x3E,
        0x40,0x41,0x45,0x46,0x48,0x49,0x4A,0x4C,0x4D,0x4E,
        0x50,0x51,0x55,0x56,0x58,0x59,0x5D,0x5E,
        0x60,0x61,0x65,0x66,0x68,0x69,0x6A,0x6C,0x6D,0x6E,
        0x70,0x71,0x75,0x76,0x78,0x79,0x7D,0x7E,
        0x81,0x84,0x85,0x86,0x88,0x8A,0x8C,0x8D,0x8E,
        0x90,0x91,0x94,0x95,0x96,0x98,0x99,0x9A,0x9D,
        0xA0,0xA1,0xA2,0xA4,0xA5,0xA6,0xA8,0xA9,0xAA,0xAC,0xAD,0xAE,
        0xB0,0xB1,0xB4,0xB5,0xB6,0xB8,0xB9,0xBA,0xBC,0xBD,0xBE,
        0xC0,0xC1,0xC4,0xC5,0xC6,0xC8,0xC9,0xCA,0xCC,0xCD,0xCE,
        0xD0,0xD1,0xD5,0xD6,0xD8,0xD9,0xDD,0xDE,
        0xE0,0xE1,0xE4,0xE5,0xE6,0xE8,0xE9,0xEA,0xEC,0xED,0xEE,
        0xF0,0xF1,0xF5,0xF6,0xF8,0xF9,0xFD,0xFE
    )

    internal fun isOfficial6502Opcode(opcode: Int): Boolean =
        (opcode and 0xFF) in official6502Opcodes

    internal fun isUnofficial6502Opcode(opcode: Int): Boolean =
        !isOfficial6502Opcode(opcode)

    fun supports(file: File): Boolean {
        if (!file.isFile || file.length() < HEADER) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val b = ByteArray(8); raf.readFully(b)
                b.copyOfRange(0, 4).contentEquals(byteArrayOf(78,69,83,0x1A)) ||
                    b.toString(Charsets.US_ASCII).startsWith("PS-X EXE")
            }
        }.getOrDefault(false)
    }

    fun supportsPsxExecutable(file: File): Boolean {
        if (!file.isFile || file.length() < PSX_HEADER) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val signature = ByteArray(8)
                raf.readFully(signature)
                signature.toString(Charsets.US_ASCII).startsWith("PS-X EXE")
            }
        }.getOrDefault(false)
    }

    fun analyze(
        input: File,
        output: File,
        sourceRole: String = "MAIN_EXECUTABLE",
        onProgress: ((String, Int, Int) -> Unit)? = null
    ): String {
        require(supports(input)) { "Unsupported console file. Expected NES iNES/NES 2.0 or PS-X EXE." }
        if (!output.exists() && !output.mkdirs()) error("Could not create console output directory.")
        RandomAccessFile(input, "r").use { raf ->
            val signature = ByteArray(8); raf.seek(0); raf.readFully(signature)
            return if (signature.toString(Charsets.US_ASCII).startsWith("PS-X EXE"))
                analyzePsx(input, raf, output, sourceRole, onProgress) else analyzeNes(input, raf, output, onProgress)
        }
    }

    private fun findPsyqSignatureRoot(input: File): File {
        var directory: File? = input.absoluteFile.parentFile
        val fallback = File(input.parentFile, "psyq-signatures")
        while (true) {
            val current = directory ?: break
            val direct = File(current, "psyq-signatures")
            if (direct.isDirectory) return direct
            val projectInput = File(current, "input/psyq-signatures")
            if (projectInput.isDirectory) return projectInput
            directory = current.parentFile
        }
        return fallback
    }

    private fun analyzePsx(
        input: File,
        raf: RandomAccessFile,
        out: File,
        sourceRole: String,
        onProgress: ((String, Int, Int) -> Unit)?
    ): String {
        require(raf.length() >= PSX_HEADER) { "PS-X EXE is shorter than its 0x800-byte header." }
        val h = ByteArray(PSX_HEADER)
        raf.seek(0)
        raf.readFully(h)

        val pc0 = u32(h, 0x10)
        val gp0 = u32(h, 0x14)
        val textAddress = u32(h, 0x18)
        val declaredTextSize = u32(h, 0x1C)
        val dataAddress = u32(h, 0x20)
        val dataSize = u32(h, 0x24)
        val bssAddress = u32(h, 0x28)
        val bssSize = u32(h, 0x2C)
        val stackBase = u32(h, 0x30)
        val stackOffset = u32(h, 0x34)
        val initialSp = if (stackBase == 0L) 0L else (stackBase + stackOffset) and 0xFFFF_FFFFL
        val marker = h.copyOfRange(0x4C, 0x80).toString(Charsets.ISO_8859_1)
            .replace("\u0000", "").trim()

        val available = (raf.length() - PSX_HEADER).coerceAtLeast(0)
        val size = minOf(declaredTextSize, available, MAX_ASM.toLong()).toInt()
        require(size >= 4) { "PS-X EXE contains no usable text payload." }
        val raw = File(out, "psx-text.bin")
        copyRange(raf, PSX_HEADER.toLong(), size.toLong(), raw)
        val bytes = ByteArray(size)
        raf.seek(PSX_HEADER.toLong())
        raf.readFully(bytes)

        File(out, "psx-header.txt").writeText(buildString {
            appendLine("DecompileKIX · PS-X EXE HEADER")
            appendLine("Magic: PS-X EXE")
            appendLine("Header bytes: 0x800")
            appendLine("PC0 (initial PC): 0x" + hex(pc0))
            appendLine("GP0 (initial GP): 0x" + hex(gp0))
            appendLine("T_ADDR (load address): 0x" + hex(textAddress))
            appendLine("T_SIZE (declared text/image bytes): " + declaredTextSize)
            appendLine("Loaded bytes: " + size)
            appendLine("D_ADDR (reserved field): 0x" + hex(dataAddress))
            appendLine("D_SIZE (reserved field): " + dataSize)
            appendLine("BSS: 0x" + hex(bssAddress) + " / " + bssSize + " bytes")
            appendLine("Stack base: 0x" + hex(stackBase))
            appendLine("Stack offset: 0x" + hex(stackOffset))
            appendLine("Initial SP: 0x" + hex(initialSp))
            appendLine("Region/title marker: " + marker)
            if ((declaredTextSize and 0x7FFL) != 0L) {
                appendLine("WARNING: declared T_SIZE is not a multiple of 0x800.")
            }
            if (size.toLong() < declaredTextSize) {
                appendLine("WARNING: payload was clamped to available file bytes / 16 MiB safety cap.")
            }
            if ((textAddress and 3L) != 0L) appendLine("WARNING: T_ADDR is not four-byte aligned.")
            if ((pc0 and 3L) != 0L) appendLine("WARNING: PC0 is not four-byte aligned.")
            if (pc0 < textAddress || pc0 + 4L > textAddress + size.toLong()) {
                appendLine("WARNING: PC0 is outside the loaded text/image range.")
            }
        }, Charsets.UTF_8)

        onProgress?.invoke("Reading PS-X EXE header and initial registers", 1, 5)
        val signatureRoot = findPsyqSignatureRoot(input)
        val resultMessage = PsxMipsAnalyzer.analyze(
            input.name,
            out,
            bytes,
            textAddress,
            pc0,
            gp0,
            initialSp,
            sourceRole,
            listOf(signatureRoot),
            onProgress
        )
        onProgress?.invoke("PS1 MIPS functions and reports written", 5, 5)

        File(out, "psx-analysis.txt").appendText(buildString {
            appendLine()
            appendLine("PS-X EXE HEADER SUMMARY")
            appendLine("PC0: 0x" + hex(pc0))
            appendLine("GP0: 0x" + hex(gp0))
            appendLine("T_ADDR: 0x" + hex(textAddress))
            appendLine("T_SIZE: " + declaredTextSize + " bytes")
            appendLine("BSS: 0x" + hex(bssAddress) + " / " + bssSize)
            appendLine("Stack: 0x" + hex(stackBase) + " + " + stackOffset + " => SP 0x" + hex(initialSp))
            appendLine("Region marker: " + marker)
            appendLine("Raw loaded payload: " + raw.name)
            appendLine("Header details: psx-header.txt")
        }, Charsets.UTF_8)

        return resultMessage
    }

    private fun analyzeNes(
        input: File,
        raf: RandomAccessFile,
        out: File,
        onProgress: ((String, Int, Int) -> Unit)?
    ): String {
        val h = ByteArray(HEADER); raf.seek(0); raf.readFully(h)
        val f6 = h[6].toInt() and 255; val f7 = h[7].toInt() and 255
        val nes2 = (f7 and 0x0C) == 0x08
        val trainerFlag = (f6 and 4) != 0
        val mapper = ((f6 ushr 4) and 15) or (f7 and 0xF0) or
            (if (nes2) ((h[8].toInt() and 15) shl 8) else 0)
        val submapper = if (nes2) (h[8].toInt() ushr 4) and 15 else 0
        val prgSize = romSize(h[4].toInt() and 255, if (nes2) (h[9].toInt() ushr 4) and 15 else 0, 16384)
        val chrSize = romSize(h[5].toInt() and 255, if (nes2) h[9].toInt() and 15 else 0, 8192)
        val trainerSize = if (trainerFlag) TRAINER.toLong() else 0L
        val prgOffset = HEADER.toLong() + trainerSize
        require(prgSize > 0 && prgOffset <= raf.length() && prgSize <= raf.length() - prgOffset) {
            "NES PRG-ROM size from header exceeds file bounds."
        }
        require(chrSize <= raf.length() - prgOffset - prgSize) { "NES CHR-ROM size from header exceeds file bounds." }
        val trainer = if (trainerFlag) File(out, "trainer.bin") else null
        val prg = File(out, "prg-rom.bin")
        val chr = if (chrSize > 0) File(out, "chr-rom.bin") else null
        val sourceStamp = input.canonicalPath + "|" + input.length() + "|" + input.lastModified() +
            "|" + prgOffset + "|" + prgSize + "|" + chrSize
        val sourceManifest = File(out, "nes-source-cache.meta")
        val allExtractedFilesPresent = prg.isFile && prg.length() == prgSize &&
            (!trainerFlag || (trainer != null && trainer.isFile && trainer.length() == trainerSize)) &&
            (chrSize == 0L || (chr != null && chr.isFile && chr.length() == chrSize))
        val canReuseExtractedFiles = allExtractedFilesPresent &&
            runCatching { sourceManifest.readText(Charsets.UTF_8) == sourceStamp }.getOrDefault(false)
        if (!canReuseExtractedFiles) {
            sourceManifest.delete()
            onProgress?.invoke("Extracting cartridge data", 1, 5)
            if (trainerFlag && trainer != null) copyRange(raf, HEADER.toLong(), trainerSize, trainer)
            copyRange(raf, prgOffset, prgSize, prg)
            if (chrSize > 0 && chr != null) copyRange(raf, prgOffset + prgSize, chrSize, chr)
            val tempManifest = File(out, sourceManifest.name + ".tmp")
            tempManifest.writeText(sourceStamp, Charsets.UTF_8)
            if (!tempManifest.renameTo(sourceManifest)) {
                tempManifest.delete()
                error("Could not save the NES extraction cache marker.")
            }
        }

        val count = minOf(prgSize, MAX_ASM.toLong()).toInt()
        val rom = ByteArray(count); raf.seek(prgOffset); raf.readFully(rom)
        val banks = ((count + 0x3FFF) / 0x4000).coerceAtLeast(1)
        val formatName = if (nes2) "NES 2.0" else "iNES 1.0"
        val trainerName = trainer?.name ?: "none"
        val chrName = chr?.name ?: "CHR RAM/no CHR-ROM"
        val analystRamSymbols = NesRamSymbolDatabase.load(input.parentFile)
        val chrPreviewMessage = NesChrTileDecoder.decode(chr, out)
        val asm = File(out, "nes-prg-disassembly.asm")
        // Vector-based tracing determines the instruction boundaries before Assembly is written.

        val vectorBytes = ByteArray(6)
        if (prgSize >= 6) {
            raf.seek(prgOffset + prgSize - 6)
            raf.readFully(vectorBytes)
        }
        val vectors = if (prgSize >= 6) {
            "NMI=0x" + hex(u16(vectorBytes, 0).toLong(), 4) +
                ", RESET=0x" + hex(u16(vectorBytes, 2).toLong(), 4) +
                ", IRQ=0x" + hex(u16(vectorBytes, 4).toLong(), 4)
        } else "unavailable"
        val checkpointFile = File(out, "nes-analysis-checkpoint.bin")
        val cachedFlow = loadNesCheckpoint(checkpointFile, input, mapper, count)
        if (cachedFlow != null && isNesAnalysisComplete(out)) {
            onProgress?.invoke("Existing NES analysis restored; no re-decompilation needed", 1, 1)
            return "Existing NES analysis restored: " + cachedFlow.functions.size +
                " functions and " + NesControlFlowAnalyzer.uniqueInstructionCount(cachedFlow) +
                " unique reachable instructions. CHR tile preview is available under nes-chr-tiles/."
        }
        var lastProgressMarker = 0
        val controlFlow = cachedFlow ?: NesControlFlowAnalyzer.analyze(
            rom, mapper, vectorBytes, prgSize > count
        ) { stage, current, total ->
            onProgress?.invoke(stage, current, total)
            if (current - lastProgressMarker >= 12000) {
                lastProgressMarker = current
                writeProgressMarker(out, stage, current, total)
            }
        }.also { result -> saveNesCheckpoint(checkpointFile, input, mapper, count, result) }
        if (cachedFlow != null) onProgress?.invoke("Resuming from saved control-flow checkpoint", 1, 1)
        cleanupLegacyNesOutputs(out)
        // Automatically inferred roles are weaker than explicit analyst/project names.
        // The latter take precedence and retain their ANALYST_HINT/PROJECT_OVERRIDE confidence.
        val ramSymbols = NesRamSymbolDatabase.infer(controlFlow) + analystRamSymbols
        val capstoneAuditMessage = NesCapstoneAudit.run(rom, controlFlow, out)
        val radare2ExportMessage = NesRadare2Interop.write(prg, controlFlow, out)
        val uniqueInstructionCount = NesControlFlowAnalyzer.uniqueInstructionCount(controlFlow)
        onProgress?.invoke("Writing vector-led Assembly", 0, uniqueInstructionCount)
        writeReachableAssemblyListing(asm, controlFlow)
        writeAssemblyIndex(out, controlFlow)
        onProgress?.invoke("Saving analysis reports", 1, 4)
        NesControlFlowAnalyzer.writeReports(controlFlow, out, rom, ramSymbols)
        onProgress?.invoke("Generating pseudo-C and function files", 2, 4)
        val controlFlowCMessage = NesPseudoCDecompiler.generateControlFlow(controlFlow, out, ramSymbols)
        val mirror = when { (f6 and 8) != 0 -> "Four-screen"; (f6 and 1) != 0 -> "Vertical"; else -> "Horizontal" }
        val trailing = raf.length() - prgOffset - prgSize - chrSize
        File(out, "nes-analysis.txt").writeText(buildString {
            appendLine("DecompileKIX · NINTENDO NES ROM")
            appendLine("Input: ${input.name}")
            appendLine("Format: $formatName")
            appendLine("Mapper: $mapper; submapper: $submapper")
            appendLine("PRG-ROM: $prgSize bytes; CHR-ROM: $chrSize bytes")
            appendLine("Trainer: $trainerName")
            appendLine("Mirroring: $mirror; battery flag: ${(f6 and 2) != 0}")
            appendLine("PRG 16-KiB banks: ${(prgSize + 16383) / 16384}; CHR 8-KiB banks: ${(chrSize + 8191) / 8192}")
            appendLine("Vectors from PRG tail: $vectors")
            appendLine("Trailing undeclared bytes: $trailing")
            appendLine("Extracted: ${prg.name}, $chrName")
            appendLine("Assembly: ${asm.name}")
            appendLine("Grouped Assembly: nes-reachable-assembly.asm")
            appendLine("Assembly strategy: vector-led control-flow tracing; no linear sweep")
            appendLine("Reachable pseudo-C: nes-pseudocode.c")
            appendLine("Function report: nes-function-report.txt")
            appendLine("Control flow: nes-control-flow.txt / nes-control-flow.json")
            appendLine("Call graph: nes-call-graph.txt")
            appendLine("Per-function C / ASM: nes-functions/")
            appendLine("Index: nes-assembly-index.txt")
            appendLine("Unique reachable instructions: $uniqueInstructionCount")
            appendLine("C output note: structured pseudo-C is a control-flow reconstruction; it is not guaranteed original source.")
            appendLine("Analysis caveat: indirect dispatch recovery and RAM role labels are heuristic candidates requiring ROM/runtime verification.")
            appendLine("Structured pseudo-C: nes-structured-pseudocode.c")
            appendLine("RAM symbol map: nes-symbol-map.txt; RAM access roles: nes-ram-inference.txt")
            appendLine("CHR tile atlases: nes-chr-tiles-index.txt")
            appendLine("Suspicious unofficial-opcode boundaries: nes-suspicious-code.txt (strict official-only mode)")
            appendLine("RAM auto-inference: AUTO_HIGH / AUTO_MEDIUM / AUTO_LOW candidates; analyst hints remain separate")
            appendLine("Capstone audit: $capstoneAuditMessage")
            appendLine("Capstone report: nes-capstone-audit.txt")
            appendLine("radare2/libr export: $radare2ExportMessage")
            appendLine("radare2 script: nes-radare2-analysis.r2")
            appendLine("radare2 license note: external radare2 core is LGPLv3; plugins carry their own licenses.")
            if (prgSize > count) appendLine("WARNING: disassembly limited to $count bytes.")
            controlFlow.warnings.forEach { appendLine("WARNING: " + it) }
            appendLine("Checkpoint: nes-analysis-checkpoint.bin is reused for the exact unchanged input file.")
        })
        writeProgressMarker(out, "Complete", uniqueInstructionCount, uniqueInstructionCount)
        onProgress?.invoke("NES analysis complete", 4, 4)
        return "NES ROM analyzed: mapper " + mapper + ", PRG " + prgSize + " bytes, CHR " + chrSize +
            " bytes. " + chrPreviewMessage + " " + controlFlowCMessage
    }

    private fun isNesAnalysisComplete(output: File): Boolean {
        val progress = File(output, "nes-analysis-progress.txt")
        if (!progress.isFile || !runCatching {
                progress.readText(Charsets.UTF_8).lineSequence().any { it.trim() == "stage=Complete" }
            }.getOrDefault(false)) return false
        return listOf(
            "nes-analysis.txt",
            "nes-prg-disassembly.asm",
            "nes-function-report.txt",
            "nes-control-flow.json",
            "nes-pseudocode.c",
            "nes-pseudocode.h",
            "nes-structured-pseudocode.c",
            "nes-chr-tiles-index.txt",
            "nes-ram-inference.txt",
            "nes-suspicious-code.txt",
            "nes-capstone-audit.txt",
            "nes-radare2-import.txt",
            "nes-radare2-analysis.r2"
        ).all { File(output, it).isFile && File(output, it).length() > 0L } &&
            File(output, "nes-functions").isDirectory
    }

    private fun cleanupLegacyNesOutputs(output: File) {
        File(output, "nes-asm-parts").deleteRecursively()
        File(output, "nes-functions").deleteRecursively()
        File(output, "nes-pseudocode-linear.c").delete()
        File(output, "nes-prg-disassembly.raw.asm").delete()
        output.listFiles()?.forEach { file ->
            if (file.name.matches(Regex("nes-pseudocode-bank-\\d+\\.c")) ||
                file.name.matches(Regex("nes-reachable-bank-\\d+\\.asm"))) {
                file.delete()
            }
        }
    }

    private data class NesAnalysisCheckpoint(
        val schema: Int,
        val path: String,
        val length: Long,
        val modified: Long,
        val mapper: Int,
        val prgBytes: Int,
        val result: NesControlFlowAnalyzer.Result
    ) : Serializable

    private fun loadNesCheckpoint(
        checkpoint: File,
        input: File,
        mapper: Int,
        prgBytes: Int
    ): NesControlFlowAnalyzer.Result? {
        if (!checkpoint.isFile || checkpoint.length() == 0L) return null
        return runCatching {
            ObjectInputStream(GZIPInputStream(FileInputStream(checkpoint).buffered())).use { stream ->
                val saved = stream.readObject() as? NesAnalysisCheckpoint ?: return@use null
                if (saved.schema != 4 ||
                    saved.path != input.canonicalPath ||
                    saved.length != input.length() ||
                    saved.modified != input.lastModified() ||
                    saved.mapper != mapper ||
                    saved.prgBytes != prgBytes
                ) null else saved.result
            }
        }.getOrNull()
    }

    private fun saveNesCheckpoint(
        checkpoint: File,
        input: File,
        mapper: Int,
        prgBytes: Int,
        result: NesControlFlowAnalyzer.Result
    ) {
        val temporary = File(checkpoint.parentFile, checkpoint.name + ".tmp")
        ObjectOutputStream(GZIPOutputStream(BufferedOutputStream(FileOutputStream(temporary)))).use { stream ->
            stream.writeObject(NesAnalysisCheckpoint(
                4, input.canonicalPath, input.length(), input.lastModified(), mapper, prgBytes, result
            ))
        }
        if (checkpoint.exists() && !checkpoint.delete()) {
            temporary.delete()
            error("Could not replace the existing NES analysis checkpoint.")
        }
        if (!temporary.renameTo(checkpoint)) {
            temporary.delete()
            error("Could not finalize the NES analysis checkpoint.")
        }
    }

    private fun writeProgressMarker(output: File, stage: String, current: Int, total: Int) {
        val target = File(output, "nes-analysis-progress.txt")
        val temporary = File(output, target.name + ".tmp")
        temporary.writeText(
            "stage=" + stage + "\ncompleted=" + current + "\ntotal=" + total + "\n",
            Charsets.UTF_8
        )
        if (target.exists()) target.delete()
        temporary.renameTo(target)
    }

    private fun writeAssemblyIndex(output: File, result: NesControlFlowAnalyzer.Result) {
        File(output, "nes-assembly-index.txt").writeText(buildString {
            appendLine("DecompileKIX · VECTOR-LED NES ASSEMBLY INDEX")
            appendLine("Reachable functions: " + result.functions.size)
            appendLine("Unique reachable instructions: " + NesControlFlowAnalyzer.uniqueInstructionCount(result))
            appendLine("Function-local instruction references: " + result.functions.sumOf { it.instructions.size })
            appendLine("Only vector-reachable instructions and resolved control-flow targets are decoded.")
            appendLine("Unreached bytes remain in the complete prg-rom.bin; they are not linearly swept.")
            appendLine("Primary listing: nes-prg-disassembly.asm")
            appendLine("Grouped listing: nes-reachable-assembly.asm")
            appendLine("Per-function Assembly and C: nes-functions/")
        }, Charsets.UTF_8)
    }

    private fun writeReachableAssemblyListing(
        file: File,
        result: NesControlFlowAnalyzer.Result
    ) {
        val byPhysicalOffset = HashMap<Int, NesControlFlowAnalyzer.Instruction>()
        result.functions.forEach { function ->
            function.instructions.forEach { instruction ->
                val absolute = instruction.bank * 0x4000 + instruction.offset
                val previous = byPhysicalOffset[absolute]
                if (previous == null ||
                    (instruction.address == 0xC001 && previous.address != 0xC001)
                ) byPhysicalOffset[absolute] = instruction
            }
        }
        file.bufferedWriter(Charsets.UTF_8).use { writer ->
            writer.appendLine("; DecompileKIX · NES 6502 vector-led PRG disassembly")
            writer.appendLine("; No linear sweep. Unknown bytes remain in prg-rom.bin as raw data.")
            writer.append("; Reachable physical instruction starts: ").appendLine(byPhysicalOffset.size.toString())
            result.entries.forEach { entry ->
                writer.append("; VECTOR ").append(entry.name).append(" = $")
                    .append(hex(entry.address.toLong(), 4)).append(" -> ")
                val candidate = entry.candidates.firstOrNull()
                if (candidate == null) writer.appendLine("unmapped")
                else writer.append("bank").append(candidate.bank.toString())
                    .append("+").appendLine(hex(candidate.offset.toLong(), 4))
            }
            var currentBank = -1
            byPhysicalOffset.entries.sortedBy { it.key }.forEach { pair ->
                val instruction = pair.value
                val bank = pair.key / 0x4000
                if (bank != currentBank) {
                    currentBank = bank
                    writer.newLine()
                    writer.append("; ===== REACHABLE PRG BANK ").append(bank.toString()).appendLine(" =====")
                }
                val bytes = instruction.bytes.joinToString(" ") { hex(it.toLong(), 2) }.padEnd(8)
                writer.append("bank").append(bank.toString().padStart(2, '0'))
                    .append("+").append(hex(instruction.offset.toLong(), 4))
                    .append("  ").append(bytes).append("  ")
                    .append(instruction.mnemonic)
                    .append(if (instruction.operand.isBlank()) "" else " " + instruction.operand)
                    .append("  ; CPU=$").append(hex(instruction.address.toLong(), 4))
                    .appendLine(" [REACHABLE_CODE]")
            }
        }
    }

    private fun hardwareRegisterName(address: Int): String? = when (address) {
        0x2000 -> "PPUCTRL"
        0x2001 -> "PPUMASK"
        0x2002 -> "PPUSTATUS"
        0x2003 -> "OAMADDR"
        0x2004 -> "OAMDATA"
        0x2005 -> "PPUSCROLL"
        0x2006 -> "PPUADDR"
        0x2007 -> "PPUDATA"
        0x4000 -> "APU_PULSE1_CTRL"
        0x4001 -> "APU_PULSE1_SWEEP"
        0x4002 -> "APU_PULSE1_TIMER_LO"
        0x4003 -> "APU_PULSE1_TIMER_HI"
        0x4004 -> "APU_PULSE2_CTRL"
        0x4005 -> "APU_PULSE2_SWEEP"
        0x4006 -> "APU_PULSE2_TIMER_LO"
        0x4007 -> "APU_PULSE2_TIMER_HI"
        0x4008 -> "APU_TRIANGLE_CTRL"
        0x400A -> "APU_TRIANGLE_TIMER_LO"
        0x400B -> "APU_TRIANGLE_TIMER_HI"
        0x400C -> "APU_NOISE_CTRL"
        0x400E -> "APU_NOISE_PERIOD"
        0x400F -> "APU_NOISE_LENGTH"
        0x4010 -> "DMC_CTRL"
        0x4011 -> "DMC_DIRECT_LOAD"
        0x4012 -> "DMC_SAMPLE_ADDRESS"
        0x4013 -> "DMC_SAMPLE_LENGTH"
        0x4014 -> "OAM_DMA"
        0x4015 -> "APU_STATUS"
        0x4016 -> "CONTROLLER_1"
        0x4017 -> "APU_FRAME_COUNTER"
        else -> null
    }

    private fun symbolicAddress(address: Int, width: Int): String {
        val value = hex(address.toLong(), width)
        val label = hardwareRegisterName(address)
            ?: if (address in 0x0000..0x07FF) "RAM_" + hex(address.toLong(), 4) else return "\$" + value
        return label + " (\$" + value + ")"
    }

    private fun operand(mode: String, lo: Int, hi: Int, pc: Int): String {
        val address = lo or (hi shl 8)
        return when (mode) {
            "imp" -> ""
            "acc" -> "A"
            "imm" -> "#\$" + hex(lo.toLong(), 2)
            "zp" -> symbolicAddress(lo, 2)
            "zpx" -> symbolicAddress(lo, 2) + ",X"
            "zpy" -> symbolicAddress(lo, 2) + ",Y"
            "abs" -> symbolicAddress(address, 4)
            "abx" -> symbolicAddress(address, 4) + ",X"
            "aby" -> symbolicAddress(address, 4) + ",Y"
            "ind" -> "(" + symbolicAddress(address, 4) + ")"
            "indx" -> "(" + symbolicAddress(lo, 2) + ",X)"
            "indy" -> "(" + symbolicAddress(lo, 2) + "),Y"
            "rel" -> {
                val displacement = if ((lo and 0x80) != 0) lo - 256 else lo
                "\$" + hex(((pc + 2 + displacement) and 65535).toLong(), 4)
            }
            else -> ""
        }
    }

    private fun romSize(lsb: Int, msb: Int, unit: Int): Long {
        if (msb != 15) return Math.multiplyExact(((msb shl 8) or lsb).toLong(), unit.toLong())
        val exponent = lsb ushr 2
        val multiplier = (lsb and 3) * 2 + 1
        require(exponent <= 52) { "NES 2.0 ROM exponent exceeds safe processing bounds." }
        return Math.multiplyExact(1L shl exponent, multiplier.toLong())
    }

    private fun copyRange(raf: RandomAccessFile, offset: Long, size: Long, target: File) {
        require(offset >= 0 && size >= 0 && offset <= raf.length() && size <= raf.length() - offset) { "ROM extent is outside file bounds." }
        target.parentFile?.let { if (!it.exists()) it.mkdirs() }
        val buffer = ByteArray(64 * 1024); raf.seek(offset)
        FileOutputStream(target).use { out ->
            var remaining = size
            while (remaining > 0) {
                val n = minOf(buffer.size.toLong(), remaining).toInt()
                val got = raf.read(buffer, 0, n)
                if (got <= 0) error("Unexpected end of console ROM.")
                out.write(buffer, 0, got); remaining -= got.toLong()
            }
        }
    }
    private fun u32(b: ByteArray, p: Int): Long =
        (b[p].toLong() and 255) or ((b[p+1].toLong() and 255) shl 8) or
        ((b[p+2].toLong() and 255) shl 16) or ((b[p+3].toLong() and 255) shl 24)
    private fun u16(b: ByteArray, p: Int) = (b[p].toInt() and 255) or ((b[p+1].toInt() and 255) shl 8)
    private fun hex(v: Long, width: Int = 8) = java.lang.Long.toHexString(v).uppercase(Locale.ROOT).padStart(width, '0')
}
