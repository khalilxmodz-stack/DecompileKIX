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
        val cFile = File(outputDirectory, "nes-pseudocode-linear.c")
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
            c.appendLine("extern void nes_set_nz(nes_cpu_t *, uint8_t);")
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
            appendLine("Linear reference pseudo-C: ${cFile.name}")
            appendLine("Reachability-based pseudo-C: nes-pseudocode.c")
            appendLine("Each ASM part covers at most 0x${hex(PART_BYTES.toLong(), 4)} bytes from one PRG bank.")
            partNames.forEach { name ->
                val key = File(name).nameWithoutExtension
                appendLine("- $name (${counts[key] ?: 0} rows)")
            }
            appendLine()
            appendLine("Pseudo-C uses an abstract CPU/bus model; it is not original C and is not a complete emulator.")
        }, Charsets.UTF_8)
        return "$translated 6502 rows retained in nes-pseudocode-linear.c; ${partNames.size} compact Assembly parts saved."
    }



    /** Writes reachability-based C/ASM split by detected subroutine and PRG bank. */
    fun generateControlFlow(
        result: NesControlFlowAnalyzer.Result,
        outputDirectory: File
    ): String {
        val functionRoot = File(outputDirectory, "nes-functions")
        if (!functionRoot.exists() && !functionRoot.mkdirs()) error("Could not create NES function output directory.")
        val symbols = result.functions.associate { it.id to functionSymbol(it.id) }
        val header = controlFlowHeader(result.functions, symbols)
        val allC = buildString {
            append(header)
            result.functions.forEach { append(renderFunction(it, result, symbols)) }
            if (result.functions.isEmpty()) appendLine("/* No valid reachable function could be recovered from the supplied entry vectors. */")
        }
        File(outputDirectory, "nes-pseudocode.c").writeText(allC, Charsets.UTF_8)

        val allAssembly = StringBuilder()
        result.functions.forEach { function ->
            val stem = "function_" + function.id.lowercase(Locale.ROOT)
            File(functionRoot, stem + ".c").writeText(header + renderFunction(function, result, symbols), Charsets.UTF_8)
            val asmText = buildString {
                appendLine("; DecompileKIX · reachable NES function " + function.id)
                appendLine("; Start: 0x" + hex(function.startAddress, 4) + " · bank " + function.bank)
                appendLine("; This is reachable code only; raw PRG listing remains available separately.")
                appendLine()
                function.instructions.forEach { instruction ->
                    append("bank").append(instruction.bank.toString().padStart(2, '0'))
                        .append("+").append(hex(instruction.offset, 4))
                        .append("  0x").append(hex(instruction.address, 4)).append("  ")
                        .append(instruction.bytes.joinToString(" ") { hex(it, 2) }.padEnd(8))
                        .append("  ").append(instruction.mnemonic)
                        .append(if (instruction.operand.isBlank()) "" else " " + instruction.operand)
                        .appendLine()
                }
                if (function.endReasons.isNotEmpty()) appendLine("; End paths: " + function.endReasons.joinToString("; "))
            }
            File(functionRoot, stem + ".asm").writeText(asmText, Charsets.UTF_8)
            allAssembly.appendLine(asmText.trimEnd()).appendLine()
        }
        File(outputDirectory, "nes-reachable-assembly.asm").writeText(
            "; DecompileKIX · reachable NES Assembly grouped by detected function\n\n" + allAssembly,
            Charsets.UTF_8
        )

        result.functions.map { it.bank }.distinct().sorted().forEach { bank ->
            val bankFunctions = result.functions.filter { it.bank == bank }
            File(outputDirectory, "nes-pseudocode-bank-" + bank.toString().padStart(2, '0') + ".c")
                .writeText(buildString {
                    append(header)
                    bankFunctions.forEach { append(renderFunction(it, result, symbols)) }
                }, Charsets.UTF_8)
            val bankAssembly = buildString {
                appendLine("; DecompileKIX · reachable Assembly for PRG bank " + bank)
                bankFunctions.forEach { function ->
                    appendLine()
                    appendLine("; Function " + function.id)
                    function.instructions.forEach { instruction ->
                        append("0x").append(hex(instruction.address, 4)).append("  ")
                            .append(instruction.bytes.joinToString(" ") { hex(it, 2) }.padEnd(8))
                            .append("  ").append(instruction.mnemonic)
                            .append(if (instruction.operand.isBlank()) "" else " " + instruction.operand)
                            .appendLine()
                    }
                }
            }
            File(outputDirectory, "nes-reachable-bank-" + bank.toString().padStart(2, '0') + ".asm")
                .writeText(bankAssembly, Charsets.UTF_8)
        }

        File(outputDirectory, "nes-pseudocode-index.txt").writeText(buildString {
            appendLine("DecompileKIX · NES CONTROL-FLOW OUTPUT INDEX")
            appendLine("Detected functions: " + result.functions.size)
            appendLine("Call edges: " + result.callEdges.size)
            appendLine("Reachable instructions: " + result.functions.sumOf { it.instructions.size })
            appendLine("Master C: nes-pseudocode.c")
            appendLine("Per-bank C: nes-pseudocode-bank-XX.c")
            appendLine("Per-function files: nes-functions/function_bxx_xxxx.c and .asm")
            appendLine("Reachable Assembly: nes-reachable-assembly.asm")
            appendLine("Raw linear listing remains in nes-prg-disassembly.asm and nes-asm-parts/.")
            appendLine("C output uses helper functions for CPU flags, memory, stack, ALU, and branch conditions.")
            appendLine("This is not original source code and is not a standalone emulator.")
        }, Charsets.UTF_8)

        return "Found " + result.functions.size + " reachable function(s), " + result.callEdges.size +
            " call edge(s), and generated bank/function C + Assembly files."
    }

    private fun functionSymbol(id: String): String =
        "nes_fn_" + id.lowercase(Locale.ROOT).replace(Regex("[^a-z0-9_]"), "_")

    private fun labelSymbol(instruction: NesControlFlowAnalyzer.Instruction): String =
        "L_B" + instruction.bank.toString().padStart(2, '0') + "_" + hex(instruction.address, 4)

    private fun controlFlowHeader(
        functions: List<NesControlFlowAnalyzer.FunctionAnalysis>,
        symbols: Map<String, String>
    ): String = buildString {
        appendLine("/* DecompileKIX · reachable NES 6502 pseudo-C; not original source. */")
        appendLine("#include <stdint.h>")
        appendLine("typedef struct { uint8_t a, x, y, sp, p; uint16_t pc; } nes_cpu_t;")
        appendLine("extern uint8_t nes_read8(nes_cpu_t *, uint16_t);")
        appendLine("extern void nes_write8(nes_cpu_t *, uint16_t, uint8_t);")
        appendLine("extern uint8_t nes_read_indirect_x(nes_cpu_t *, uint8_t);")
        appendLine("extern uint8_t nes_read_indirect_y(nes_cpu_t *, uint8_t);")
        appendLine("extern uint16_t nes_addr_indirect_x(nes_cpu_t *, uint8_t);")
        appendLine("extern uint16_t nes_addr_indirect_y(nes_cpu_t *, uint8_t);")
        appendLine("extern void nes_alu(nes_cpu_t *, const char *, uint8_t);")
        appendLine("extern void nes_compare(nes_cpu_t *, const char *, uint8_t);")
        appendLine("extern void nes_set_nz(nes_cpu_t *, uint8_t);")
        appendLine("extern void nes_shift_a(nes_cpu_t *, const char *);")
        appendLine("extern void nes_shift_mem(nes_cpu_t *, const char *, uint16_t);")
        appendLine("extern void nes_rmw(nes_cpu_t *, const char *, uint16_t);")
        appendLine("extern void nes_stack(nes_cpu_t *, const char *);")
        appendLine("extern void nes_call(nes_cpu_t *, uint16_t);")
        appendLine("extern void nes_jump_indirect(nes_cpu_t *, uint16_t);")
        appendLine("extern int nes_branch_taken(nes_cpu_t *, const char *);")
        appendLine("extern void nes_flag(nes_cpu_t *, const char *, int);")
        appendLine("extern void nes_interrupt(nes_cpu_t *, const char *);")
        appendLine("extern void nes_halt(nes_cpu_t *);")
        appendLine("extern void nes_unofficial(nes_cpu_t *, const char *, uint8_t, uint16_t);")
        appendLine()
        functions.forEach { function ->
            appendLine("void " + (symbols[function.id] ?: functionSymbol(function.id)) + "(nes_cpu_t *cpu);")
        }
        appendLine()
    }

    private fun renderFunction(
        function: NesControlFlowAnalyzer.FunctionAnalysis,
        result: NesControlFlowAnalyzer.Result,
        symbols: Map<String, String>
    ): String = buildString {
        val instructions = function.instructions
        appendLine("/* Function " + function.id + " · entry 0x" + hex(function.startAddress, 4) +
            " · PRG bank " + function.bank + " */")
        appendLine("void " + functionSymbol(function.id) + "(nes_cpu_t *cpu) {")
        if (instructions.isEmpty()) {
            appendLine("    return;")
            appendLine("}")
            appendLine()
            return@buildString
        }

        fun findLocal(address: Int?, sourceBank: Int): NesControlFlowAnalyzer.Instruction? {
            if (address == null) return null
            val candidates = instructions.filter { it.address == (address and 0xFFFF) }
            return candidates.firstOrNull { it.bank == sourceBank }
                ?: candidates.firstOrNull { it.bank == result.fixedBank }
                ?: candidates.singleOrNull()
        }

        instructions.forEach { instruction ->
            appendLine(labelSymbol(instruction) + ":")
            append("    /* 0x").append(hex(instruction.address, 4)).append("  ")
                .append(instruction.bytes.joinToString(" ") { hex(it, 2) })
                .append("  ").append(instruction.mnemonic)
                .append(if (instruction.operand.isBlank()) "" else " " + instruction.operand)
                .appendLine(" */")
            val next = findLocal(instruction.fallthrough, instruction.bank)

            when {
                instruction.mnemonic in setOf("BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ") -> {
                    val takenEdges = result.flowEdges.filter {
                        it.functionId == function.id && it.fromBank == instruction.bank &&
                            it.fromAddress == instruction.address && it.kind == "BRANCH_TAKEN"
                    }.distinctBy { it.toBank.toString() + ":" + it.toAddress.toString() }
                    val notTakenEdges = result.flowEdges.filter {
                        it.functionId == function.id && it.fromBank == instruction.bank &&
                            it.fromAddress == instruction.address && it.kind == "BRANCH_NOT_TAKEN"
                    }.distinctBy { it.toBank.toString() + ":" + it.toAddress.toString() }
                    val taken = if (takenEdges.size == 1) instructions.firstOrNull {
                        it.bank == takenEdges[0].toBank && it.address == takenEdges[0].toAddress
                    } else null
                    val notTaken = if (notTakenEdges.size == 1) instructions.firstOrNull {
                        it.bank == notTakenEdges[0].toBank && it.address == notTakenEdges[0].toAddress
                    } else null

                    if (taken != null && notTaken != null) {
                        appendLine("    if (nes_branch_taken(cpu, \"" + instruction.mnemonic + "\")) goto " +
                            labelSymbol(taken) + "; else goto " + labelSymbol(notTaken) + ";")
                    } else if (taken != null) {
                        appendLine("    if (nes_branch_taken(cpu, \"" + instruction.mnemonic + "\")) goto " + labelSymbol(taken) + ";")
                        appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                        appendLine("    return;")
                    } else if (notTaken != null) {
                        appendLine("    if (nes_branch_taken(cpu, \"" + instruction.mnemonic + "\")) {")
                        appendLine("        cpu->pc = (uint16_t)0x" + hex(instruction.target ?: 0, 4) + ";")
                        appendLine("        return;")
                        appendLine("    }")
                        appendLine("    goto " + labelSymbol(notTaken) + ";")
                    } else {
                        appendLine("    cpu->pc = nes_branch_taken(cpu, \"" + instruction.mnemonic +
                            "\") ? (uint16_t)0x" + hex(instruction.target ?: 0, 4) +
                            " : (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                        appendLine("    return;")
                    }
                }
                instruction.mnemonic == "JSR" -> {
                    val callees = result.callEdges.filter {
                        it.callerId == function.id && it.fromBank == instruction.bank &&
                            it.fromAddress == instruction.address && it.targetAddress == instruction.target
                    }.distinctBy { it.calleeId }
                    appendLine("    nes_call(cpu, (uint16_t)0x" + hex(instruction.target ?: 0, 4) + ");")
                    if (callees.size == 1 && symbols.containsKey(callees[0].calleeId)) {
                        appendLine("    " + symbols.getValue(callees[0].calleeId) + "(cpu);")
                    } else if (callees.isNotEmpty()) {
                        appendLine("    /* Bank selection is ambiguous; candidate callees: " +
                            callees.joinToString { it.calleeId } + " */")
                    } else {
                        appendLine("    /* Callee body was not mapped into scanned PRG. */")
                    }
                    if (next != null) appendLine("    goto " + labelSymbol(next) + ";")
                    else {
                        appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                        appendLine("    return;")
                    }
                }
                instruction.mnemonic == "JMP" && instruction.mode == "ind" -> {
                    appendLine("    nes_jump_indirect(cpu, (uint16_t)0x" + hex(instruction.target ?: 0, 4) + ");")
                    appendLine("    return;")
                }
                instruction.mnemonic == "JMP" -> {
                    val jumps = result.flowEdges.filter {
                        it.functionId == function.id && it.fromBank == instruction.bank &&
                            it.fromAddress == instruction.address && it.kind == "JUMP"
                    }.distinctBy { it.toBank.toString() + ":" + it.toAddress.toString() }
                    val destination = if (jumps.size == 1) instructions.firstOrNull {
                        it.bank == jumps[0].toBank && it.address == jumps[0].toAddress
                    } else null
                    if (destination != null) appendLine("    goto " + labelSymbol(destination) + ";")
                    else {
                        appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.target ?: 0, 4) + ";")
                        appendLine("    return;")
                    }
                }
                instruction.mnemonic == "RTS" || instruction.mnemonic == "RTI" -> {
                    appendLine("    nes_stack(cpu, \"" + instruction.mnemonic + "\");")
                    appendLine("    return;")
                }
                instruction.mnemonic == "BRK" -> {
                    appendLine("    nes_interrupt(cpu, \"BRK\");")
                    appendLine("    return;")
                }
                instruction.mnemonic == "KIL" -> {
                    appendLine("    nes_halt(cpu);")
                    appendLine("    return;")
                }
                else -> {
                    val row = Row(
                        bank = instruction.bank,
                        offset = instruction.offset,
                        base = (instruction.address - instruction.offset) and 0xFFFF,
                        bytes = instruction.bytes,
                        mnemonic = instruction.mnemonic,
                        operand = instruction.operand,
                        mode = instruction.mode
                    )
                    append("    ").appendLine(translate(row))
                    if (next != null) appendLine("    goto " + labelSymbol(next) + ";")
                    else {
                        appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                        appendLine("    return;")
                    }
                }
            }
        }
        appendLine("    return;")
        appendLine("}")
        appendLine()
    }

    private fun translate(row: Row): String {
        val m = row.mnemonic
        val op = row.operand
        val value = valueExpression(row.mode, op)
        val address = addressExpression(row.mode, op)
        val target = "0x${hex(operandValue(op).toLong(), 4)}"
        return when (m) {
            "LDA" -> "cpu->a = $value; nes_set_nz(cpu, cpu->a);"
            "LDX" -> "cpu->x = $value; nes_set_nz(cpu, cpu->x);"
            "LDY" -> "cpu->y = $value; nes_set_nz(cpu, cpu->y);"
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
            "TAX" -> "cpu->x = cpu->a; nes_set_nz(cpu, cpu->x);"
            "TAY" -> "cpu->y = cpu->a; nes_set_nz(cpu, cpu->y);"
            "TXA" -> "cpu->a = cpu->x; nes_set_nz(cpu, cpu->a);"
            "TYA" -> "cpu->a = cpu->y; nes_set_nz(cpu, cpu->a);"
            "TSX" -> "cpu->x = cpu->sp; nes_set_nz(cpu, cpu->x);"
            "TXS" -> "cpu->sp = cpu->x;"
            "INX" -> "cpu->x = (uint8_t)(cpu->x + 1); nes_set_nz(cpu, cpu->x);"
            "INY" -> "cpu->y = (uint8_t)(cpu->y + 1); nes_set_nz(cpu, cpu->y);"
            "DEX" -> "cpu->x = (uint8_t)(cpu->x - 1); nes_set_nz(cpu, cpu->x);"
            "DEY" -> "cpu->y = (uint8_t)(cpu->y - 1); nes_set_nz(cpu, cpu->y);"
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
