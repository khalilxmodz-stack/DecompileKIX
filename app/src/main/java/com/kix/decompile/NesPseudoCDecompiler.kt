package com.kix.decompile

import java.io.BufferedWriter
import java.io.File
import java.util.Locale

/** 6502 instruction-level pseudo-C generator. This is not original source recovery. */
internal object NesPseudoCDecompiler {
    private const val PART_BYTES = 0x800
    private val rowPattern = Regex("^bank(\\d+)\\+([0-9A-Fa-f]{4})\\s{2,}([0-9A-Fa-f ]+?)\\s{2,}([A-Za-z.]+)\\s*(.*)$")
    private val bankPattern = Regex("PRG bank (\\d+), approximate CPU base 0x([0-9A-Fa-f]+)")

    private data class Row(
        val bank: Int, val offset: Int, val base: Int, val bytes: List<Int>,
        val mnemonic: String, val operand: String, val mode: String
    ) {
        val address: Int get() = (base + offset) and 0xFFFF
        val byteText: String get() = bytes.joinToString(" ") { "%02X".format(Locale.ROOT, it) }
    }

    fun generate(assembly: File, outputDirectory: File): String {
        require(assembly.isFile) { "NES Assembly listing not found." }
        val parts = File(outputDirectory, "nes-asm-parts")
        if (!parts.exists() && !parts.mkdirs()) error("Could not create NES Assembly parts directory.")
        val cFile = File(outputDirectory, "nes-pseudocode.c")
        val indexFile = File(outputDirectory, "nes-assembly-index.txt")
        val partNames = mutableListOf<String>()
        val counts = mutableMapOf<String, Int>()
        var partWriter: BufferedWriter? = null
        var partKey = ""
        var currentBase = 0x8000
        var cBank = -1
        var translated = 0
        var skipped = 0

        cFile.bufferedWriter(Charsets.UTF_8).use { c ->
            c.appendLine("/* DecompileKIX · NES 6502 instruction-level pseudo-C")
            c.appendLine(" * Linear sweep output, NOT the original game's C source.")
            c.appendLine(" * Mapper banking, PPU/APU side effects and undocumented opcodes need manual work.")
            c.appendLine(" */")
            c.appendLine("#include <stdint.h>")
            c.appendLine("typedef struct { uint8_t a, x, y, sp, p; uint16_t pc; } nes_cpu_t;")
            c.appendLine("extern uint8_t nes_read8(nes_cpu_t *, uint16_t);")
            c.appendLine("extern void nes_write8(nes_cpu_t *, uint16_t, uint8_t);")
            c.appendLine("extern uint8_t nes_read_indirect_x(nes_cpu_t *, uint8_t);")
            c.appendLine("extern uint8_t nes_read_indirect_y(nes_cpu_t *, uint8_t);")
            c.appendLine("extern uint16_t nes_addr_indirect_x(nes_cpu_t *, uint8_t);")
            c.appendLine("extern uint16_t nes_addr_indirect_y(nes_cpu_t *, uint8_t);")
            c.appendLine("extern void nes_alu(nes_cpu_t *, const char *, uint8_t);")
            c.appendLine("extern void nes_compare(nes_cpu_t *, const char *, uint8_t);")
            c.appendLine("extern void nes_shift_a(nes_cpu_t *, const char *);")
            c.appendLine("extern void nes_shift_mem(nes_cpu_t *, const char *, uint16_t);")
            c.appendLine("extern void nes_rmw(nes_cpu_t *, const char *, uint16_t);")
            c.appendLine("extern void nes_stack(nes_cpu_t *, const char *);")
            c.appendLine("extern void nes_call(nes_cpu_t *, uint16_t);")
            c.appendLine("extern void nes_jump_indirect(nes_cpu_t *, uint16_t);")
            c.appendLine("extern void nes_branch(nes_cpu_t *, const char *, uint16_t, uint16_t);")
            c.appendLine("extern void nes_flag(nes_cpu_t *, const char *, int);")
            c.appendLine("extern void nes_interrupt(nes_cpu_t *, const char *);")
            c.appendLine("extern void nes_halt(nes_cpu_t *);")
            c.appendLine("extern void nes_unofficial(nes_cpu_t *, const char *, uint8_t, uint16_t);")
            c.appendLine()

            try {
                assembly.bufferedReader(Charsets.UTF_8).useLines { lines ->
                    lines.forEach { line ->
                        val header = bankPattern.find(line)
                        if (header != null) {
                            val bank = header.groupValues[1].toIntOrNull() ?: return@forEach
                            currentBase = header.groupValues[2].toIntOrNull(16) ?: currentBase
                            if (cBank != bank) {
                                if (cBank >= 0) c.appendLine("    return;").appendLine("}").appendLine()
                                cBank = bank
                                c.appendLine("/* PRG bank $cBank · base 0x${hex(currentBase, 4)} */")
                                c.appendLine("void nes_prg_bank_${cBank.toString().padStart(2, '0')}(nes_cpu_t *cpu) {")
                            }
                            return@forEach
                        }
                        val match = rowPattern.matchEntire(line) ?: return@forEach
                        val bank = match.groupValues[1].toIntOrNull() ?: return@forEach
                        val offset = match.groupValues[2].toIntOrNull(16) ?: return@forEach
                        val bytes = match.groupValues[3].trim().split(Regex("\\s+")).mapNotNull { it.toIntOrNull(16) }
                        if (bytes.isEmpty()) { skipped++; return@forEach }
                        val mnemonic = match.groupValues[4].uppercase(Locale.ROOT)
                        val operand = match.groupValues[5].substringBefore(" ;").trim()
                        val row = Row(bank, offset, currentBase, bytes, mnemonic, operand,
                            ConsoleRomAnalyzer.modeForOpcode(bytes[0]))

                        val partNumber = offset / PART_BYTES
                        val key = "bank-${bank.toString().padStart(2, '0')}-part-$partNumber"
                        if (key != partKey) {
                            partWriter?.close()
                            partKey = key
                            val name = "$key.asm"
                            partNames.add("nes-asm-parts/$name")
                            partWriter = File(parts, name).bufferedWriter(Charsets.UTF_8)
                            partWriter!!.appendLine("; DecompileKIX · split NES Assembly")
                            partWriter!!.appendLine("; Bank $bank · CPU base 0x${hex(currentBase, 4)}")
                            partWriter!!.appendLine("; PRG chunk starts at 0x${hex((partNumber * PART_BYTES).toLong(), 4)}")
                            partWriter!!.appendLine()
                        }
                        partWriter!!.append("0x${hex(row.address, 4)}  ${row.byteText.padEnd(8)}  ")
                            .append(row.mnemonic.padEnd(4))
                            .append(if (row.operand.isBlank()) "" else " ${row.operand}")
                        partWriter!!.newLine()
                        counts[key] = (counts[key] ?: 0) + 1

                        c.append("    /* 0x${hex(row.address, 4)}  ${row.byteText}  ${row.mnemonic}")
                            .append(if (row.operand.isBlank()) "" else " ${row.operand}")
                            .appendLine(" */")
                        c.append("    ").appendLine(translate(row))
                        translated++
                    }
                }
            } finally {
                partWriter?.close()
            }
            if (cBank >= 0) c.appendLine("    return;").appendLine("}")
        }

        indexFile.writeText(buildString {
            appendLine("DecompileKIX · NES OUTPUT INDEX")
            appendLine("Instruction rows translated: $translated")
            appendLine("Rows skipped: $skipped")
            appendLine("Assembly chunks: ${partNames.size}")
            appendLine("Pseudo-C: ${cFile.name}")
            appendLine("Each ASM part covers at most 0x${hex(PART_BYTES.toLong(), 4)} bytes from one PRG bank.")
            partNames.forEach { name ->
                val key = File(name).nameWithoutExtension
                appendLine("- $name (${counts[key] ?: 0} rows)")
            }
            appendLine()
            appendLine("Pseudo-C uses an abstract CPU/bus model; it is not original C and is not a complete emulator.")
        }, Charsets.UTF_8)
        return "$translated 6502 rows translated to nes-pseudocode.c; ${partNames.size} compact Assembly parts saved."
    }

    private fun translate(row: Row): String {
        val m = row.mnemonic
        val op = row.operand
        val value = valueExpression(row.mode, op)
        val address = addressExpression(row.mode, op)
        val target = "0x${hex(operandValue(op).toLong(), 4)}"
        return when (m) {
            "LDA" -> "cpu->a = $value;"
            "LDX" -> "cpu->x = $value;"
            "LDY" -> "cpu->y = $value;"
            "STA" -> "nes_write8(cpu, $address, cpu->a);"
            "STX" -> "nes_write8(cpu, $address, cpu->x);"
            "STY" -> "nes_write8(cpu, $address, cpu->y);"
            "ADC", "SBC", "AND", "ORA", "EOR", "BIT" -> "nes_alu(cpu, \"$m\", $value);"
            "CMP", "CPX", "CPY" -> "nes_compare(cpu, \"$m\", $value);"
            "INC", "DEC" -> "nes_rmw(cpu, \"$m\", $address);"
            "ASL", "LSR", "ROL", "ROR" ->
                if (row.mode == "acc") "nes_shift_a(cpu, \"$m\");" else "nes_shift_mem(cpu, \"$m\", $address);"
            "JMP" -> if (row.mode == "ind") "nes_jump_indirect(cpu, (uint16_t)$target); return;"
                else "cpu->pc = (uint16_t)$target; return;"
            "JSR" -> "nes_call(cpu, (uint16_t)$target);"
            "RTS" -> "nes_stack(cpu, \"RTS\"); return;"
            "RTI" -> "nes_stack(cpu, \"RTI\"); return;"
            "PHA", "PHP", "PLA", "PLP" -> "nes_stack(cpu, \"$m\");"
            "TAX" -> "cpu->x = cpu->a;"
            "TAY" -> "cpu->y = cpu->a;"
            "TXA" -> "cpu->a = cpu->x;"
            "TYA" -> "cpu->a = cpu->y;"
            "TSX" -> "cpu->x = cpu->sp;"
            "TXS" -> "cpu->sp = cpu->x;"
            "INX" -> "cpu->x = (uint8_t)(cpu->x + 1);"
            "INY" -> "cpu->y = (uint8_t)(cpu->y + 1);"
            "DEX" -> "cpu->x = (uint8_t)(cpu->x - 1);"
            "DEY" -> "cpu->y = (uint8_t)(cpu->y - 1);"
            "CLC" -> "nes_flag(cpu, \"C\", 0);"
            "SEC" -> "nes_flag(cpu, \"C\", 1);"
            "CLI" -> "nes_flag(cpu, \"I\", 0);"
            "SEI" -> "nes_flag(cpu, \"I\", 1);"
            "CLV" -> "nes_flag(cpu, \"V\", 0);"
            "CLD" -> "nes_flag(cpu, \"D\", 0);"
            "SED" -> "nes_flag(cpu, \"D\", 1);"
            "BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ" ->
                "nes_branch(cpu, \"$m\", (uint16_t)$target, (uint16_t)0x${hex((row.address + row.bytes.size) and 0xFFFF, 4)}); return;"
            "BRK" -> "nes_interrupt(cpu, \"BRK\"); return;"
            "NOP" -> "/* no operation */"
            "KIL" -> "nes_halt(cpu); return;"
            "SLO", "RLA", "SRE", "RRA", "SAX", "ANC", "ALR", "ARR", "XAA",
            "AHX", "TAS", "SHY", "SHX", "LAX", "LAS", "DCP", "AXS", "ISC" ->
                "nes_unofficial(cpu, \"$m\", 0x${hex(row.bytes[0].toLong(), 2)}, (uint16_t)$target);"
            else -> "nes_unofficial(cpu, \"$m\", 0x${hex(row.bytes[0].toLong(), 2)}, (uint16_t)$target);"
        }
    }

    private fun valueExpression(mode: String, operand: String): String {
        if (mode == "imm") return "0x${hex(operandValue(operand).toLong(), 2)}"
        if (mode == "acc") return "cpu->a"
        val raw = operandValue(operand)
        return when (mode) {
            "indx" -> "nes_read_indirect_x(cpu, 0x${hex(raw.toLong(), 2)})"
            "indy" -> "nes_read_indirect_y(cpu, 0x${hex(raw.toLong(), 2)})"
            else -> "nes_read8(cpu, ${addressExpression(mode, operand)})"
        }
    }

    private fun addressExpression(mode: String, operand: String): String {
        val value = operandValue(operand)
        val width = if (mode.startsWith("zp") || mode == "indx" || mode == "indy") 2 else 4
        val literal = "0x${hex(value.toLong(), width)}"
        return when (mode) {
            "zp" -> literal
            "zpx" -> "(uint8_t)($literal + cpu->x)"
            "zpy" -> "(uint8_t)($literal + cpu->y)"
            "abs" -> literal
            "abx" -> "(uint16_t)($literal + cpu->x)"
            "aby" -> "(uint16_t)($literal + cpu->y)"
            "indx" -> "nes_addr_indirect_x(cpu, (uint8_t)$literal)"
            "indy" -> "nes_addr_indirect_y(cpu, (uint8_t)$literal)"
            else -> literal
        }
    }

    private fun operandValue(operand: String): Int =
        Regex("\\$([0-9A-Fa-f]+)").find(operand)?.groupValues?.getOrNull(1)?.toIntOrNull(16) ?: 0

    private fun hex(value: Int, width: Int): String = hex(value.toLong(), width)

    private fun hex(value: Long, width: Int): String =
        java.lang.Long.toHexString(value).uppercase(Locale.ROOT).padStart(width, '0')
}
