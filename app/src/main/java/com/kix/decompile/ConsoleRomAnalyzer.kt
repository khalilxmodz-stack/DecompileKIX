package com.kix.decompile
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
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

    fun analyze(input: File, output: File): String {
        require(supports(input)) { "Unsupported console file. Expected NES iNES/NES 2.0 or PS-X EXE." }
        if (!output.exists() && !output.mkdirs()) error("Could not create console output directory.")
        RandomAccessFile(input, "r").use { raf ->
            val signature = ByteArray(8); raf.seek(0); raf.readFully(signature)
            return if (signature.toString(Charsets.US_ASCII).startsWith("PS-X EXE"))
                analyzePsx(input, raf, output) else analyzeNes(input, raf, output)
        }
    }

    private fun analyzePsx(input: File, raf: RandomAccessFile, out: File): String {
        require(raf.length() >= PSX_HEADER) { "PS-X EXE is shorter than its 0x800-byte header." }
        val h = ByteArray(PSX_HEADER); raf.seek(0); raf.readFully(h)
        val pc = u32(h, 0x10); val gp = u32(h, 0x14)
        val load = u32(h, 0x18); val declared = u32(h, 0x1C)
        val dataAddr = u32(h, 0x20); val dataSize = u32(h, 0x24)
        val bssAddr = u32(h, 0x28); val bssSize = u32(h, 0x2C)
        val stackAddr = u32(h, 0x30); val stackSize = u32(h, 0x34)
        val available = (raf.length() - PSX_HEADER).coerceAtLeast(0)
        val size = minOf(declared, available, MAX_ASM.toLong())
        require(size >= 4) { "PS-X EXE contains no usable text payload." }
        val raw = File(out, "psx-text.bin"); copyRange(raf, PSX_HEADER.toLong(), size, raw)
        val bytes = ByteArray(size.toInt()); raf.seek(PSX_HEADER.toLong()); raf.readFully(bytes)
        val decoded = if (NativeCapstone.isAvailable) NativeCapstone.disassemble(
            bytes, load, 3, 1 shl 2, 100000
        ) else "; Capstone unavailable; raw text is preserved in psx-text.bin.\n"
        val asm = File(out, "psx-disassembly.asm")
        asm.writeText(buildString {
            appendLine("; DecompileKIX · PlayStation 1 PS-X EXE")
            appendLine("; CPU: R3000A / MIPS-I compatible")
            appendLine("; PC=0x${hex(pc)} GP=0x${hex(gp)}")
            appendLine("; Load address=0x${hex(load)}; declared text bytes=$declared")
            appendLine("; Data=0x${hex(dataAddr)} / $dataSize; BSS=0x${hex(bssAddr)} / $bssSize")
            appendLine("; Stack=0x${hex(stackAddr)} / $stackSize")
            appendLine("; Raw unknown instructions are preserved by Capstone.")
            appendLine(); append(decoded)
        })
        val pseudoC = File(out, "psx-pseudocode.c")
        val pseudoRows = MipsPseudoCDecompiler.generate(asm, pseudoC, 32)
        File(out, "psx-analysis.txt").writeText(buildString {
            appendLine("DecompileKIX · PLAYSTATION 1 PS-X EXE")
            appendLine("File: ${input.name}")
            appendLine("File size: ${raf.length()} bytes; header: 0x800 bytes")
            appendLine("PC: 0x${hex(pc)}; GP: 0x${hex(gp)}")
            appendLine("Text address: 0x${hex(load)}; declared: $declared; processed: $size")
            if (size < declared) appendLine("WARNING: payload size clamped to file bounds / 16 MiB safety cap.")
            appendLine("Data: 0x${hex(dataAddr)} / $dataSize")
            appendLine("BSS: 0x${hex(bssAddr)} / $bssSize")
            appendLine("Stack: 0x${hex(stackAddr)} / $stackSize")
            appendLine("Capstone: ${NativeCapstone.version()}")
            appendLine("Assembly: ${asm.name}; raw text: ${raw.name}")
            appendLine("Pseudo-C: ${pseudoC.name} ($pseudoRows translated instruction rows; heuristic)")
            appendLine("Note: this does not recover original C/C++ source or unpack every proprietary game archive.")
        })
        return "PS1 PS-X EXE analyzed: $size text bytes processed; $pseudoRows pseudo-C rows generated."
    }

    private fun analyzeNes(input: File, raf: RandomAccessFile, out: File): String {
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
        val trainer = if (trainerFlag) File(out, "trainer.bin").also { copyRange(raf, HEADER.toLong(), trainerSize, it) } else null
        val prg = File(out, "prg-rom.bin"); copyRange(raf, prgOffset, prgSize, prg)
        val chr = if (chrSize > 0) File(out, "chr-rom.bin").also { copyRange(raf, prgOffset + prgSize, chrSize, it) } else null

        val count = minOf(prgSize, MAX_ASM.toLong()).toInt()
        val rom = ByteArray(count); raf.seek(prgOffset); raf.readFully(rom)
        val banks = ((count + 0x3FFF) / 0x4000).coerceAtLeast(1)
        val formatName = if (nes2) "NES 2.0" else "iNES 1.0"
        val trainerName = trainer?.name ?: "none"
        val chrName = chr?.name ?: "CHR RAM/no CHR-ROM"
        val asm = File(out, "nes-prg-disassembly.asm")
        asm.bufferedWriter(Charsets.UTF_8).use { w ->
            w.appendLine("; DecompileKIX · NES 6502 PRG ROM")
            w.appendLine("; Format: $formatName; mapper=$mapper submapper=$submapper")
            w.appendLine("; Bank CPU addresses are estimates; mapper switching is not emulated.")
            var p = 0
            while (p < rom.size) {
                val bank = p / 0x4000
                val inBank = p % 0x4000
                val end = minOf(rom.size, (bank + 1) * 0x4000)
                val base = when { prgSize == 16384L -> 0xC000; prgSize == 32768L -> 0x8000; bank == banks - 1 -> 0xC000; else -> 0x8000 }
                if (inBank == 0) {
                    w.appendLine()
                    w.appendLine("; ===== PRG bank $bank, approximate CPU base 0x${base.toString(16).uppercase(Locale.ROOT)} =====")
                }
                val op = ops[rom[p].toInt() and 255]
                val len = when (op.mode) { "imp","acc" -> 1; "imm","zp","zpx","zpy","indx","indy","rel" -> 2; else -> 3 }
                if (p + len > end) {
                    w.appendLine(String.format(Locale.ROOT, "bank%02d+%04X  .byte 0x%02X ; bank boundary", bank, inBank, rom[p].toInt() and 255)); p++; continue
                }
                val lo = if (len > 1) rom[p + 1].toInt() and 255 else 0
                val hi = if (len > 2) rom[p + 2].toInt() and 255 else 0
                val raw = (0 until len).joinToString(" ") { "%02X".format(Locale.ROOT, rom[p + it].toInt() and 255) }
                w.append(String.format(Locale.ROOT, "bank%02d+%04X  %-8s  ", bank, inBank, raw))
                    .append(op.name.padEnd(4)).append(" ").append(operand(op.mode, lo, hi, base + inBank))
                    .append(if (op.name in unofficial) " ; unofficial opcode" else "")
                w.newLine()
                p += len
            }
            if (prgSize > count) w.appendLine("; LIMIT: listing covers first $count of $prgSize PRG bytes.")
        }
        val pseudoCMessage = NesPseudoCDecompiler.generate(asm, out)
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
        val controlFlow = NesControlFlowAnalyzer.analyze(rom, mapper, vectorBytes, prgSize > count)
        NesControlFlowAnalyzer.writeReports(controlFlow, out, rom)
        val controlFlowCMessage = NesPseudoCDecompiler.generateControlFlow(controlFlow, out)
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
            appendLine("Split Assembly: nes-asm-parts/")
            appendLine("Raw linear pseudo-C: nes-pseudocode-linear.c")
            appendLine("Reachable pseudo-C: nes-pseudocode.c")
            appendLine("Function report: nes-function-report.txt")
            appendLine("Control flow: nes-control-flow.txt / nes-control-flow.json")
            appendLine("Call graph: nes-call-graph.txt")
            appendLine("Per-function C / ASM: nes-functions/")
            appendLine("Index: nes-assembly-index.txt")
            appendLine("C output note: reachable 6502 instruction lift plus a retained linear reference; not original source.")
            if (prgSize > count) appendLine("WARNING: disassembly limited to $count bytes.")
            appendLine("Limitations: no mapper emulation, graphics/audio decoder or bank-state reconstruction. CPU bank addresses are approximate.")
        })
        return "NES ROM analyzed: mapper " + mapper + ", PRG " + prgSize + " bytes, CHR " + chrSize + " bytes. " + pseudoCMessage + " " + controlFlowCMessage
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
