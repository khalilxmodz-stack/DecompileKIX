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
                        c.append("    ").appendLine(translate(row, ramSymbols))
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



    /** Emits one shared C header and function-oriented C/ASM without next-line gotos. */
    fun generateControlFlow(
        result: NesControlFlowAnalyzer.Result,
        outputDirectory: File,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol> = emptyMap()
    ): String {
        val functionRoot = File(outputDirectory, "nes-functions")
        if (!functionRoot.exists() && !functionRoot.mkdirs()) error("Could not create NES function output directory.")
        val symbols = result.functions.associate { it.id to functionSymbol(it.id) }
        File(outputDirectory, "nes-pseudocode.h").writeText(
            controlFlowHeader(result, symbols), Charsets.UTF_8
        )

        // Stream aggregate outputs to disk. Do not hold the entire decompilation
        // and a second Assembly copy in memory at the same time.
        File(outputDirectory, "nes-pseudocode.c").bufferedWriter(Charsets.UTF_8).use { writer ->
            writer.appendLine("/* DecompileKIX · reachable NES pseudo-C; not original source recovery. */")
            writer.appendLine("#include \"nes-pseudocode.h\"")
            writer.newLine()
            if (result.functions.isEmpty()) {
                writer.appendLine("/* No reachable function was mapped from the cartridge vectors. */")
            } else {
                result.functions.forEach { function ->
                    writer.append(renderFunction(function, result, symbols, ramSymbols))
                }
            }
        }

        File(outputDirectory, "nes-reachable-assembly.asm").bufferedWriter(Charsets.UTF_8).use { writer ->
            writer.appendLine("; DecompileKIX · reachable NES Assembly grouped by function")
            writer.newLine()
            result.functions.forEach { function ->
                val friendly = functionName(function, result)
                val stem = safeFileName(friendly + "_" + function.id.lowercase(Locale.ROOT))
                File(functionRoot, stem + ".c").bufferedWriter(Charsets.UTF_8).use { functionWriter ->
                    functionWriter.append("#include \"../nes-pseudocode.h\"\n\n")
                    functionWriter.append(renderFunction(function, result, symbols, ramSymbols))
                }
                val asm = renderFunctionAssembly(function, friendly)
                File(functionRoot, stem + ".asm").writeText(asm, Charsets.UTF_8)
                writer.append(asm.trimEnd())
                writer.newLine()
                writer.newLine()
            }
        }

        result.functions.map { it.bank }.distinct().sorted().forEach { bank ->
            val bankFunctions = result.functions.filter { it.bank == bank }
            File(outputDirectory, "nes-pseudocode-bank-" + bank.toString().padStart(2, '0') + ".c")
                .bufferedWriter(Charsets.UTF_8).use { writer ->
                    writer.appendLine("#include \"nes-pseudocode.h\"")
                    writer.newLine()
                    bankFunctions.forEach { function ->
                        writer.append(renderFunction(function, result, symbols, ramSymbols))
                    }
                }

            File(outputDirectory, "nes-reachable-bank-" + bank.toString().padStart(2, '0') + ".asm")
                .bufferedWriter(Charsets.UTF_8).use { writer ->
                    writer.appendLine("; Reachable Assembly for physical PRG bank " + bank)
                    bankFunctions.forEach { function ->
                        writer.newLine()
                        writer.appendLine("; " + functionName(function, result) + " / " + function.id)
                        function.instructions.forEach { instruction ->
                            writer.append("0x").append(hex(instruction.address, 4)).append("  ")
                                .append(instruction.bytes.joinToString(" ") { hex(it, 2) }.padEnd(8))
                                .append("  ").append(instruction.mnemonic)
                                .append(if (instruction.operand.isBlank()) "" else " " + instruction.operand)
                                .appendLine()
                        }
                    }
                }
        }

        val structuredStats = writeStructuredPseudoC(result, outputDirectory, symbols, ramSymbols)

        File(outputDirectory, "nes-pseudocode-index.txt").writeText(buildString {
            appendLine("DecompileKIX · NES STRUCTURED OUTPUT INDEX")
            appendLine("Detected functions: " + result.functions.size)
            appendLine("Call edges: " + result.callEdges.size)
            appendLine("Unique reachable instructions: " + NesControlFlowAnalyzer.uniqueInstructionCount(result))
            appendLine("Function-local instruction references: " + result.functions.sumOf { it.instructions.size })
            appendLine("Structured natural loops: " + structuredStats.first)
            appendLine("Remaining goto statements in structured output: " + structuredStats.second)
            appendLine("Shared C helpers/declarations: nes-pseudocode.h")
            appendLine("Instruction-level C lift: nes-pseudocode.c")
            appendLine("Loop/dispatch-structured pseudo-C: nes-structured-pseudocode.c")
            appendLine("Per-bank C: nes-pseudocode-bank-XX.c")
            appendLine("Per-function C/ASM: nes-functions/")
            appendLine("Hardware register aliases: nes-hardware-symbols.h")
            appendLine("Primary Assembly is vector-led; unreached bytes are kept in prg-rom.bin.")
            appendLine("Non-sequential goto statements are kept only where the CFG requires them.")
            appendLine("C uses actual 6502 arithmetic/flag expressions for supported instructions and external bus read/write functions.")
            appendLine("Natural back-edge loops are reconstructed as do/while where the CFG is reducible.")
            appendLine("Recovered jump-table cases are heuristic and retain candidate labels.")
            appendLine("The output remains a machine-code reconstruction, not guaranteed original game source or a complete NES emulator.")
        }, Charsets.UTF_8)

        return "Generated " + result.functions.size + " function(s), " + result.callEdges.size +
            " call edge(s), " + structuredStats.first + " structured loop(s), named RAM aliases and per-function Assembly."
    }

    private fun functionSymbol(id: String): String =
        "nes_fn_" + id.lowercase(Locale.ROOT).replace(Regex("[^a-z0-9_]"), "_")

    private fun labelSymbol(instruction: NesControlFlowAnalyzer.Instruction): String =
        "L_B" + instruction.bank.toString().padStart(2, '0') + "_" + hex(instruction.address, 4)

    private fun safeFileName(value: String): String =
        value.lowercase(Locale.ROOT).replace(Regex("[^a-z0-9_-]+"), "_").trim('_').take(100)

    private fun functionName(
        function: NesControlFlowAnalyzer.FunctionAnalysis,
        result: NesControlFlowAnalyzer.Result
    ): String {
        val roots = function.roots.joinToString(" ").lowercase(Locale.ROOT)
        if ("vector reset" in roots) return "reset"
        if ("vector nmi" in roots) return "nmi_handler"
        if ("vector irq/brk" in roots) return "irq_handler"
        val instructionAddresses = function.instructions.map { it.address }.toSet()
        val accesses = result.hardwareAccesses.filter {
            it.bank == function.bank && it.instructionAddress in instructionAddresses
        }
        return when {
            accesses.any { it.registerAddress == 0x4016 } -> "controller_io_" + hex(function.startAddress, 4)
            accesses.any { it.registerAddress == 0x4014 } -> "oam_dma_" + hex(function.startAddress, 4)
            accesses.any { it.registerAddress in 0x2000..0x2007 } -> "ppu_io_" + hex(function.startAddress, 4)
            accesses.any { it.registerAddress in 0x4000..0x4017 } -> "apu_io_" + hex(function.startAddress, 4)
            else -> "subroutine_" + function.id.lowercase(Locale.ROOT)
        }
    }

    private fun controlFlowHeader(
        result: NesControlFlowAnalyzer.Result,
        symbols: Map<String, String>
    ): String = buildString {
        appendLine("#ifndef DECOMPILEKIX_NES_PSEUDOCODE_H")
        appendLine("#define DECOMPILEKIX_NES_PSEUDOCODE_H")
        appendLine("#include <stdint.h>")
        appendLine("#include \"nes-hardware-symbols.h\"")
        appendLine()
        appendLine("typedef struct { uint8_t a, x, y, sp, p; uint16_t pc; } nes_cpu_t;")
        appendLine("extern uint8_t nes_read8(nes_cpu_t *cpu, uint16_t address);")
        appendLine("extern void nes_write8(nes_cpu_t *cpu, uint16_t address, uint8_t value);")
        appendLine("extern void nes_unofficial(nes_cpu_t *cpu, const char *name, uint8_t opcode, uint16_t operand);")
        appendLine()
        appendLine("#define NES_FLAG_C 0x01u")
        appendLine("#define NES_FLAG_Z 0x02u")
        appendLine("#define NES_FLAG_I 0x04u")
        appendLine("#define NES_FLAG_D 0x08u")
        appendLine("#define NES_FLAG_V 0x40u")
        appendLine("#define NES_FLAG_N 0x80u")
        appendLine("#define NES_SHIFT_ASL 0")
        appendLine("#define NES_SHIFT_LSR 1")
        appendLine("#define NES_SHIFT_ROL 2")
        appendLine("#define NES_SHIFT_ROR 3")
        appendLine()
        appendLine("static inline void nes_set_flag(nes_cpu_t *cpu, uint8_t mask, int enabled) {")
        appendLine("    if (enabled) cpu->p = (uint8_t)(cpu->p | mask);")
        appendLine("    else cpu->p = (uint8_t)(cpu->p & (uint8_t)~mask);")
        appendLine("}")
        appendLine("static inline void nes_set_nz(nes_cpu_t *cpu, uint8_t value) {")
        appendLine("    nes_set_flag(cpu, NES_FLAG_Z, value == 0u);")
        appendLine("    nes_set_flag(cpu, NES_FLAG_N, (value & 0x80u) != 0u);")
        appendLine("}")
        appendLine("static inline void nes_adc(nes_cpu_t *cpu, uint8_t value) {")
        appendLine("    uint8_t old = cpu->a;")
        appendLine("    uint16_t sum = (uint16_t)old + (uint16_t)value + ((cpu->p & NES_FLAG_C) ? 1u : 0u);")
        appendLine("    uint8_t result = (uint8_t)sum;")
        appendLine("    nes_set_flag(cpu, NES_FLAG_C, sum > 0xFFu);")
        appendLine("    nes_set_flag(cpu, NES_FLAG_V, ((~(old ^ value) & (old ^ result)) & 0x80u) != 0u);")
        appendLine("    cpu->a = result;")
        appendLine("    nes_set_nz(cpu, result);")
        appendLine("}")
        appendLine("static inline void nes_sbc(nes_cpu_t *cpu, uint8_t value) {")
        appendLine("    uint8_t old = cpu->a;")
        appendLine("    uint16_t sum = (uint16_t)old + (uint16_t)(uint8_t)~value + ((cpu->p & NES_FLAG_C) ? 1u : 0u);")
        appendLine("    uint8_t result = (uint8_t)sum;")
        appendLine("    nes_set_flag(cpu, NES_FLAG_C, sum > 0xFFu);")
        appendLine("    nes_set_flag(cpu, NES_FLAG_V, (((old ^ result) & (old ^ value)) & 0x80u) != 0u);")
        appendLine("    cpu->a = result;")
        appendLine("    nes_set_nz(cpu, result);")
        appendLine("}")
        appendLine("static inline void nes_compare(nes_cpu_t *cpu, uint8_t left, uint8_t right) {")
        appendLine("    uint8_t result = (uint8_t)(left - right);")
        appendLine("    nes_set_flag(cpu, NES_FLAG_C, left >= right);")
        appendLine("    nes_set_nz(cpu, result);")
        appendLine("}")
        appendLine("static inline void nes_bit(nes_cpu_t *cpu, uint8_t value) {")
        appendLine("    nes_set_flag(cpu, NES_FLAG_Z, (cpu->a & value) == 0u);")
        appendLine("    nes_set_flag(cpu, NES_FLAG_N, (value & NES_FLAG_N) != 0u);")
        appendLine("    nes_set_flag(cpu, NES_FLAG_V, (value & NES_FLAG_V) != 0u);")
        appendLine("}")
        appendLine("static inline uint8_t nes_shift_value(nes_cpu_t *cpu, int operation, uint8_t value) {")
        appendLine("    uint8_t carryIn = (cpu->p & NES_FLAG_C) ? 1u : 0u;")
        appendLine("    uint8_t result = value;")
        appendLine("    switch (operation) {")
        appendLine("        case NES_SHIFT_ASL: nes_set_flag(cpu, NES_FLAG_C, (value & 0x80u) != 0u); result = (uint8_t)(value << 1); break;")
        appendLine("        case NES_SHIFT_LSR: nes_set_flag(cpu, NES_FLAG_C, (value & 0x01u) != 0u); result = (uint8_t)(value >> 1); break;")
        appendLine("        case NES_SHIFT_ROL: nes_set_flag(cpu, NES_FLAG_C, (value & 0x80u) != 0u); result = (uint8_t)((value << 1) | carryIn); break;")
        appendLine("        default: nes_set_flag(cpu, NES_FLAG_C, (value & 0x01u) != 0u); result = (uint8_t)((value >> 1) | (carryIn << 7)); break;")
        appendLine("    }")
        appendLine("    nes_set_nz(cpu, result);")
        appendLine("    return result;")
        appendLine("}")
        appendLine("static inline void nes_shift_mem(nes_cpu_t *cpu, int operation, uint16_t address) {")
        appendLine("    uint8_t value = nes_read8(cpu, address);")
        appendLine("    nes_write8(cpu, address, nes_shift_value(cpu, operation, value));")
        appendLine("}")
        appendLine("static inline void nes_inc_mem(nes_cpu_t *cpu, uint16_t address, int delta) {")
        appendLine("    uint8_t value = (uint8_t)(nes_read8(cpu, address) + delta);")
        appendLine("    nes_write8(cpu, address, value);")
        appendLine("    nes_set_nz(cpu, value);")
        appendLine("}")
        appendLine("static inline void nes_push8(nes_cpu_t *cpu, uint8_t value) {")
        appendLine("    nes_write8(cpu, (uint16_t)(0x0100u | cpu->sp), value);")
        appendLine("    cpu->sp--;")
        appendLine("}")
        appendLine("static inline uint8_t nes_pop8(nes_cpu_t *cpu) {")
        appendLine("    cpu->sp++;")
        appendLine("    return nes_read8(cpu, (uint16_t)(0x0100u | cpu->sp));")
        appendLine("}")
        appendLine("static inline uint16_t nes_addr_indirect_x(nes_cpu_t *cpu, uint8_t pointer) {")
        appendLine("    uint8_t index = (uint8_t)(pointer + cpu->x);")
        appendLine("    uint8_t low = nes_read8(cpu, index);")
        appendLine("    uint8_t high = nes_read8(cpu, (uint8_t)(index + 1u));")
        appendLine("    return (uint16_t)(low | ((uint16_t)high << 8));")
        appendLine("}")
        appendLine("static inline uint16_t nes_addr_indirect_y(nes_cpu_t *cpu, uint8_t pointer) {")
        appendLine("    uint8_t low = nes_read8(cpu, pointer);")
        appendLine("    uint8_t high = nes_read8(cpu, (uint8_t)(pointer + 1u));")
        appendLine("    return (uint16_t)((low | ((uint16_t)high << 8)) + cpu->y);")
        appendLine("}")
        appendLine("static inline int nes_branch_taken(nes_cpu_t *cpu, const char *condition) {")
        appendLine("    if (condition[1] == 'P') return (cpu->p & NES_FLAG_N) == 0u;")
        appendLine("    if (condition[1] == 'M') return (cpu->p & NES_FLAG_N) != 0u;")
        appendLine("    if (condition[1] == 'V' && condition[2] == 'C') return (cpu->p & NES_FLAG_V) == 0u;")
        appendLine("    if (condition[1] == 'V' && condition[2] == 'S') return (cpu->p & NES_FLAG_V) != 0u;")
        appendLine("    if (condition[1] == 'C' && condition[2] == 'C') return (cpu->p & NES_FLAG_C) == 0u;")
        appendLine("    if (condition[1] == 'C' && condition[2] == 'S') return (cpu->p & NES_FLAG_C) != 0u;")
        appendLine("    if (condition[1] == 'N') return (cpu->p & NES_FLAG_Z) == 0u;")
        appendLine("    return (cpu->p & NES_FLAG_Z) != 0u;")
        appendLine("}")
        appendLine()
        result.functions.forEach { function ->
            appendLine("void " + (symbols[function.id] ?: functionSymbol(function.id)) + "(nes_cpu_t *cpu);")
        }
        appendLine()
        appendLine("#endif /* DECOMPILEKIX_NES_PSEUDOCODE_H */")
    }

    private fun renderFunctionAssembly(
        function: NesControlFlowAnalyzer.FunctionAnalysis,
        friendlyName: String
    ): String = buildString {
        appendLine("; DecompileKIX · reachable NES function " + friendlyName)
        appendLine("; Start: 0x" + hex(function.startAddress, 4) + " · physical bank " + function.bank)
        appendLine("; Mapper bank state is tracked; see nes-bank-switches.txt.")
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


    private data class NaturalLoop(
        val startIndex: Int,
        val endIndex: Int,
        val branch: NesControlFlowAnalyzer.Instruction
    )

    private fun detectNaturalLoops(
        function: NesControlFlowAnalyzer.FunctionAnalysis,
        result: NesControlFlowAnalyzer.Result
    ): List<NaturalLoop> {
        val instructions = function.instructions.sortedWith(
            compareBy<NesControlFlowAnalyzer.Instruction>({ it.bank }, { it.offset })
        )
        val indexByLocation = instructions.mapIndexed { index, instruction ->
            (instruction.bank.toString() + ":" + instruction.address) to index
        }.toMap()
        val candidates = mutableListOf<NaturalLoop>()

        result.flowEdges.filter {
            it.functionId == function.id && it.kind == "BRANCH_TAKEN" &&
                it.toBank != null && it.toAddress != null
        }.forEach { edge ->
            val start = indexByLocation[edge.toBank.toString() + ":" + edge.toAddress] ?: return@forEach
            val end = indexByLocation[edge.fromBank.toString() + ":" + edge.fromAddress] ?: return@forEach
            if (start >= end || end !in instructions.indices) return@forEach
            val branch = instructions[end]
            if (branch.mnemonic !in setOf("BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ")) return@forEach
            if (instructions[start].bank != branch.bank) return@forEach
            if (result.flowEdges.none {
                    it.functionId == function.id && it.fromBank == branch.bank &&
                        it.fromAddress == branch.address && it.kind == "BRANCH_NOT_TAKEN"
                }) return@forEach

            var contiguous = true
            for (index in start until end) {
                val previous = instructions[index]
                val next = instructions[index + 1]
                if (previous.bank != next.bank ||
                    previous.offset + previous.bytes.size != next.offset ||
                    previous.fallthrough != next.address ||
                    previous.mnemonic in setOf(
                        "BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ",
                        "JMP", "RTS", "RTI", "BRK", "KIL"
                    )) {
                    contiguous = false
                    break
                }
            }
            if (!contiguous) return@forEach

            val entersInterior = result.flowEdges.any { incoming ->
                if (incoming.functionId != function.id || incoming.toBank == null || incoming.toAddress == null) {
                    false
                } else {
                    val toIndex = indexByLocation[incoming.toBank.toString() + ":" + incoming.toAddress] ?: return@any false
                    if (toIndex !in (start + 1)..end) return@any false
                    val fromIndex = indexByLocation[incoming.fromBank.toString() + ":" + incoming.fromAddress]
                    fromIndex == null || fromIndex !in start..end
                }
            }
            if (!entersInterior) candidates.add(NaturalLoop(start, end, branch))
        }

        val selected = mutableListOf<NaturalLoop>()
        candidates.sortedWith(compareBy<NaturalLoop>({ it.startIndex }, { it.endIndex })).forEach { candidate ->
            if (selected.none { existing ->
                    candidate.startIndex <= existing.endIndex && existing.startIndex <= candidate.endIndex
                }) selected.add(candidate)
        }
        return selected
    }

    private fun renderStructuredFunction(
        function: NesControlFlowAnalyzer.FunctionAnalysis,
        result: NesControlFlowAnalyzer.Result,
        symbols: Map<String, String>,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol>
    ): Pair<String, Int> {
        val loops = detectNaturalLoops(function, result)
        if (loops.isEmpty()) return renderFunction(function, result, symbols, ramSymbols) to 0

        val instructions = function.instructions.sortedWith(
            compareBy<NesControlFlowAnalyzer.Instruction>({ it.bank }, { it.offset })
        )
        val instructionMap = instructions.associateBy { it.bank.toString() + ":" + it.address }
        val symbol = symbols[function.id] ?: functionSymbol(function.id)

        fun local(address: Int?, bank: Int): NesControlFlowAnalyzer.Instruction? {
            if (address == null) return null
            return instructionMap[bank.toString() + ":" + (address and 0xFFFF)]
        }

        fun sequential(from: NesControlFlowAnalyzer.Instruction, to: NesControlFlowAnalyzer.Instruction?): Boolean =
            to != null && from.bank == to.bank &&
                from.offset + from.bytes.size == to.offset && from.fallthrough == to.address

        fun flowTargets(kind: String, instruction: NesControlFlowAnalyzer.Instruction) =
            result.flowEdges.filter {
                it.functionId == function.id && it.fromBank == instruction.bank &&
                    it.fromAddress == instruction.address && it.kind == kind &&
                    it.toBank != null && it.toAddress != null
            }.mapNotNull { edge -> local(edge.toAddress, edge.toBank!!) }.distinctBy { it.key }

        fun jumpCases(instruction: NesControlFlowAnalyzer.Instruction) =
            result.flowEdges.filter {
                it.functionId == function.id && it.fromBank == instruction.bank &&
                    it.fromAddress == instruction.address && it.kind.startsWith("JUMP_TABLE_") &&
                    it.toBank != null && it.toAddress != null
            }.mapNotNull { edge ->
                val match = Regex("JUMP_TABLE_([XY]|UNKNOWN)_CASE_(\\d+)").matchEntire(edge.kind)
                    ?: return@mapNotNull null
                val target = local(edge.toAddress, edge.toBank!!) ?: return@mapNotNull null
                Triple(match.groupValues[1], match.groupValues[2].toInt(), target)
            }.distinctBy { it.second to it.third.key }

        fun translateInstruction(instruction: NesControlFlowAnalyzer.Instruction): String {
            val row = Row(
                bank = instruction.bank,
                offset = instruction.offset,
                base = (instruction.address - instruction.offset) and 0xFFFF,
                bytes = instruction.bytes,
                mnemonic = instruction.mnemonic,
                operand = instruction.operand,
                mode = instruction.mode
            )
            return translate(row, ramSymbols)
        }

        fun callStatement(instruction: NesControlFlowAnalyzer.Instruction): String {
            val callees = result.callEdges.filter {
                it.callerId == function.id && it.fromBank == instruction.bank &&
                    it.fromAddress == instruction.address && it.targetAddress == instruction.target
            }.distinctBy { it.calleeId }
            return if (callees.size == 1 && symbols.containsKey(callees[0].calleeId)) {
                "    " + symbols.getValue(callees[0].calleeId) + "(cpu);"
            } else {
                "    /* unresolved JSR target 0x" + hex(instruction.target ?: 0, 4) + " */"
            }
        }

        fun comment(instruction: NesControlFlowAnalyzer.Instruction): String =
            "    /* 0x" + hex(instruction.address, 4) + "  " +
                instruction.bytes.joinToString(" ") { hex(it, 2) } + "  " +
                instruction.mnemonic +
                (if (instruction.operand.isBlank()) "" else " " + instruction.operand) + " */"

        val output = StringBuilder()
        output.appendLine("/* " + functionName(function, result) + " · " + function.id +
            " · loop-structured control-flow reconstruction */")
        output.appendLine("void " + symbol + "(nes_cpu_t *cpu) {")
        var index = 0
        var returned = false

        while (index < instructions.size) {
            val loop = loops.firstOrNull { it.startIndex == index }
            if (loop != null) {
                val header = instructions[loop.startIndex]
                if (function.blocks.any { it.bank == header.bank && it.address == header.address }) {
                    output.appendLine(labelSymbol(header) + ":")
                }
                output.appendLine("    /* Natural loop reconstructed from a backward conditional edge. */")
                output.appendLine("    do {")
                for (bodyIndex in loop.startIndex until loop.endIndex) {
                    val bodyInstruction = instructions[bodyIndex]
                    output.appendLine(comment(bodyInstruction).replaceFirst("    ", "        "))
                    if (bodyInstruction.mnemonic == "JSR") {
                        output.appendLine(callStatement(bodyInstruction).replaceFirst("    ", "        "))
                    } else {
                        output.appendLine("        " + translateInstruction(bodyInstruction))
                    }
                }
                output.appendLine("        /* Back edge at 0x" + hex(loop.branch.address, 4) + " */")
                output.appendLine("    } while (nes_branch_taken(cpu, \"" + loop.branch.mnemonic + "\"));")
                index = loop.endIndex + 1
                returned = false
                continue
            }

            val instruction = instructions[index]
            val next = local(instruction.fallthrough, instruction.bank)
            if (function.blocks.any { it.bank == instruction.bank && it.address == instruction.address }) {
                output.appendLine(labelSymbol(instruction) + ":")
            }
            output.appendLine(comment(instruction))

            when {
                instruction.mnemonic in setOf("BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ") -> {
                    val taken = flowTargets("BRANCH_TAKEN", instruction).singleOrNull()
                    val notTaken = flowTargets("BRANCH_NOT_TAKEN", instruction).singleOrNull()
                    if (taken != null && notTaken != null) {
                        output.appendLine("    if (nes_branch_taken(cpu, \"" + instruction.mnemonic + "\")) goto " +
                            labelSymbol(taken) + ";")
                        if (!sequential(instruction, notTaken)) output.appendLine("    goto " + labelSymbol(notTaken) + ";")
                        returned = false
                    } else {
                        output.appendLine("    cpu->pc = nes_branch_taken(cpu, \"" + instruction.mnemonic +
                            "\") ? (uint16_t)0x" + hex(instruction.target ?: 0, 4) +
                            " : (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                        output.appendLine("    return;")
                        returned = true
                    }
                }
                instruction.mnemonic == "JSR" -> {
                    output.appendLine(callStatement(instruction))
                    if (!sequential(instruction, next)) {
                        if (next != null) output.appendLine("    goto " + labelSymbol(next) + ";")
                        else {
                            output.appendLine("    return;")
                            returned = true
                        }
                    } else returned = false
                }
                instruction.mnemonic == "JMP" || instruction.mnemonic == "RTS" -> {
                    val cases = jumpCases(instruction)
                    val targets = cases.map { it.third }.distinctBy { it.key }
                    val register = cases.map { it.first }.distinct().singleOrNull()
                    if (cases.size > 1 && (register == "X" || register == "Y")) {
                        output.appendLine("    /* Heuristic recovered jump-table cases; verify index values. */")
                        output.appendLine("    switch (cpu->" + register.lowercase(Locale.ROOT) + ") {")
                        cases.sortedBy { it.second }.forEach { (_, caseIndex, destination) ->
                            output.appendLine("        case 0x" + hex(caseIndex, 2) + "u: goto " + labelSymbol(destination) + ";")
                        }
                        output.appendLine("        default: return;")
                        output.appendLine("    }")
                        returned = false
                    } else if (targets.size == 1) {
                        output.appendLine("    goto " + labelSymbol(targets.single()) + ";")
                        returned = false
                    } else if (instruction.mnemonic == "JMP") {
                        val direct = flowTargets("JUMP", instruction).singleOrNull()
                        if (direct != null) {
                            output.appendLine("    goto " + labelSymbol(direct) + ";")
                            returned = false
                        } else {
                            output.appendLine("    return;")
                            returned = true
                        }
                    } else {
                        output.appendLine("    return;")
                        returned = true
                    }
                }
                instruction.mnemonic in setOf("RTI", "BRK", "KIL") -> {
                    output.appendLine("    return;")
                    returned = true
                }
                else -> {
                    output.appendLine("    " + translateInstruction(instruction))
                    if (!sequential(instruction, next)) {
                        if (next != null) {
                            output.appendLine("    goto " + labelSymbol(next) + ";")
                            returned = false
                        } else {
                            output.appendLine("    return;")
                            returned = true
                        }
                    } else returned = false
                }
            }
            index++
        }

        if (!returned) output.appendLine("    return;")
        output.appendLine("}")
        output.appendLine()
        return output.toString() to loops.size
    }

    private fun writeStructuredPseudoC(
        result: NesControlFlowAnalyzer.Result,
        outputDirectory: File,
        symbols: Map<String, String>,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol>
    ): Pair<Int, Int> {
        var loops = 0
        val file = File(outputDirectory, "nes-structured-pseudocode.c")
        file.bufferedWriter(Charsets.UTF_8).use { writer ->
            writer.appendLine("/* DecompileKIX · structured 6502 control-flow reconstruction")
            writer.appendLine(" * Natural loops become do/while when the CFG proves a single-entry backward branch.")
            writer.appendLine(" * Other irreducible branches may still require goto; jump-table cases are heuristic.")
            writer.appendLine(" * This is not original source recovery.")
            writer.appendLine(" */")
            writer.appendLine("#include \"nes-pseudocode.h\"")
            writer.newLine()
            result.functions.forEach { function ->
                val rendered = renderStructuredFunction(function, result, symbols, ramSymbols)
                writer.append(rendered.first)
                loops += rendered.second
            }
        }
        val generated = file.readText(Charsets.UTF_8)
        val gotoCount = Regex("\\bgoto\\s+").findAll(generated).count()
        File(outputDirectory, "nes-structured-report.txt").writeText(buildString {
            appendLine("DecompileKIX · NES STRUCTURED CONTROL-FLOW REPORT")
            appendLine("Functions: " + result.functions.size)
            appendLine("Unique reachable instructions: " + NesControlFlowAnalyzer.uniqueInstructionCount(result))
            appendLine("Natural loops reconstructed as do/while: " + loops)
            appendLine("Remaining explicit goto statements: " + gotoCount)
            appendLine("Only contiguous, single-entry regions with one backward conditional edge are converted to loops.")
            appendLine("Switch-like indirect dispatch is emitted only when jump-table candidates include an X/Y index hint.")
            appendLine("Irreducible flow, uncertain tables, self-modifying code and unknown bank states remain explicit limitations.")
        }, Charsets.UTF_8)
        return loops to gotoCount
    }

    private fun renderFunction(
        function: NesControlFlowAnalyzer.FunctionAnalysis,
        result: NesControlFlowAnalyzer.Result,
        symbols: Map<String, String>,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol>
    ): String = buildString {
        val instructions = function.instructions
        val symbol = symbols[function.id] ?: functionSymbol(function.id)

        fun local(address: Int?, sourceBank: Int): NesControlFlowAnalyzer.Instruction? {
            if (address == null) return null
            val candidates = instructions.filter { it.address == (address and 0xFFFF) }
            return candidates.firstOrNull { it.bank == sourceBank } ?: candidates.singleOrNull()
        }

        fun sequential(from: NesControlFlowAnalyzer.Instruction, to: NesControlFlowAnalyzer.Instruction?): Boolean =
            to != null && from.bank == to.bank &&
                from.offset + from.bytes.size == to.offset && from.fallthrough == to.address

        fun targets(kind: String, instruction: NesControlFlowAnalyzer.Instruction): List<NesControlFlowAnalyzer.Instruction> =
            result.flowEdges.filter {
                it.functionId == function.id && it.fromBank == instruction.bank &&
                    it.fromAddress == instruction.address && it.kind == kind &&
                    it.toBank != null && it.toAddress != null
            }.mapNotNull { edge ->
                instructions.firstOrNull { it.bank == edge.toBank && it.address == edge.toAddress }
            }.distinctBy { it.key }

        fun jumpTableEdges(instruction: NesControlFlowAnalyzer.Instruction) =
            result.flowEdges.filter {
                it.functionId == function.id && it.fromBank == instruction.bank &&
                    it.fromAddress == instruction.address && it.kind.startsWith("JUMP_TABLE_") &&
                    it.toBank != null && it.toAddress != null
            }.mapNotNull { edge ->
                val match = Regex("JUMP_TABLE_([XY]|UNKNOWN)_CASE_(\\d+)").matchEntire(edge.kind)
                    ?: return@mapNotNull null
                val target = instructions.firstOrNull {
                    it.bank == edge.toBank && it.address == edge.toAddress
                } ?: return@mapNotNull null
                Triple(match.groupValues[1], match.groupValues[2].toInt(), target)
            }.distinctBy { it.second to it.third.key }

        fun emitJumpTable(instruction: NesControlFlowAnalyzer.Instruction): Boolean {
            val cases = jumpTableEdges(instruction)
            if (cases.isEmpty()) return false
            val register = cases.map { it.first }.distinct().singleOrNull()
            appendLine("    /* Candidate indirect dispatch; case ordering is heuristic. */")
            if (register == "X" || register == "Y") {
                appendLine("    switch (cpu->" + register.lowercase(Locale.ROOT) + ") {")
                cases.sortedBy { it.second }.forEach { (_, caseIndex, destination) ->
                    appendLine("        case 0x" + hex(caseIndex, 2) + "u: goto " + labelSymbol(destination) + ";")
                }
                appendLine("        default: return;")
                appendLine("    }")
            } else {
                cases.sortedBy { it.second }.forEach { (_, caseIndex, destination) ->
                    appendLine("    /* table case " + caseIndex + " may dispatch to " +
                        labelSymbol(destination) + " */")
                }
                appendLine("    /* Runtime index register unresolved; targets remain candidates. */")
                appendLine("    return;")
            }
            return true
        }

        appendLine("/* " + functionName(function, result) + " · " + function.id +
            " · entry 0x" + hex(function.startAddress, 4) + " */")
        appendLine("void " + symbol + "(nes_cpu_t *cpu) {")
        if (instructions.isEmpty()) {
            appendLine("    return;")
            appendLine("}")
            appendLine()
            return@buildString
        }

        var lastEndsWithReturn = false
        instructions.forEach { instruction ->
            val isBlock = function.blocks.any { it.bank == instruction.bank && it.address == instruction.address } ||
                instruction.address == function.startAddress && instruction.bank == function.bank
            if (isBlock) appendLine(labelSymbol(instruction) + ":")
            append("    /* 0x").append(hex(instruction.address, 4)).append("  ")
                .append(instruction.bytes.joinToString(" ") { hex(it, 2) })
                .append("  ").append(instruction.mnemonic)
                .append(if (instruction.operand.isBlank()) "" else " " + instruction.operand)
                .appendLine(" */")

            val next = local(instruction.fallthrough, instruction.bank)
            when {
                instruction.mnemonic in setOf("BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ") -> {
                    val taken = targets("BRANCH_TAKEN", instruction).singleOrNull()
                    val notTaken = targets("BRANCH_NOT_TAKEN", instruction).singleOrNull()
                    if (instruction.target == instruction.fallthrough) {
                        lastEndsWithReturn = false
                    } else if (taken != null && sequential(instruction, notTaken)) {
                        appendLine("    if (nes_branch_taken(cpu, \"" + instruction.mnemonic + "\")) goto " + labelSymbol(taken) + ";")
                        lastEndsWithReturn = false
                    } else if (taken != null && notTaken != null) {
                        appendLine("    if (nes_branch_taken(cpu, \"" + instruction.mnemonic + "\")) goto " + labelSymbol(taken) + ";")
                        if (!sequential(instruction, notTaken)) appendLine("    goto " + labelSymbol(notTaken) + ";")
                        lastEndsWithReturn = false
                    } else if (taken != null) {
                        appendLine("    if (nes_branch_taken(cpu, \"" + instruction.mnemonic + "\")) goto " + labelSymbol(taken) + ";")
                        if (!sequential(instruction, next)) {
                            appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                            appendLine("    return;")
                            lastEndsWithReturn = true
                        } else lastEndsWithReturn = false
                    } else if (notTaken != null) {
                        appendLine("    if (nes_branch_taken(cpu, \"" + instruction.mnemonic + "\")) {")
                        appendLine("        cpu->pc = (uint16_t)0x" + hex(instruction.target ?: 0, 4) + ";")
                        appendLine("        return;")
                        appendLine("    }")
                        if (!sequential(instruction, notTaken)) appendLine("    goto " + labelSymbol(notTaken) + ";")
                        lastEndsWithReturn = false
                    } else {
                        appendLine("    cpu->pc = nes_branch_taken(cpu, \"" + instruction.mnemonic +
                            "\") ? (uint16_t)0x" + hex(instruction.target ?: 0, 4) +
                            " : (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                        appendLine("    return;")
                        lastEndsWithReturn = true
                    }
                }
                instruction.mnemonic == "JSR" -> {
                    val callees = result.callEdges.filter {
                        it.callerId == function.id && it.fromBank == instruction.bank &&
                            it.fromAddress == instruction.address && it.targetAddress == instruction.target
                    }.distinctBy { it.calleeId }
                    if (callees.size == 1 && symbols.containsKey(callees[0].calleeId)) {
                        appendLine("    " + symbols.getValue(callees[0].calleeId) + "(cpu);")
                    } else {
                        appendLine("    /* unresolved JSR target 0x" + hex(instruction.target ?: 0, 4) +
                            (if (callees.isNotEmpty()) ": " + callees.joinToString { it.calleeId } else "") + " */")
                    }
                    if (!sequential(instruction, next)) {
                        if (next != null) appendLine("    goto " + labelSymbol(next) + ";")
                        else {
                            appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                            appendLine("    return;")
                            lastEndsWithReturn = true
                        }
                    } else lastEndsWithReturn = false
                }
                instruction.mnemonic == "JMP" -> {
                    val tableCases = jumpTableEdges(instruction)
                    if (tableCases.isNotEmpty() && emitJumpTable(instruction)) {
                        lastEndsWithReturn = tableCases.map { it.first }.distinct().singleOrNull() == "UNKNOWN"
                    } else {
                        val destinations = targets("JUMP", instruction) +
                            targets("INDIRECT_JUMP", instruction) + targets("RTS_COMPUTED_JUMP", instruction)
                        val destination = destinations.distinctBy { it.key }.singleOrNull()
                        if (destination != null) {
                            if (!sequential(instruction, destination)) appendLine("    goto " + labelSymbol(destination) + ";")
                            lastEndsWithReturn = false
                        } else {
                            appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.target ?: 0, 4) + ";")
                            appendLine("    return;")
                            lastEndsWithReturn = true
                        }
                    }
                }
                instruction.mnemonic == "RTS" -> {
                    val tableCases = jumpTableEdges(instruction)
                    val computed = targets("RTS_COMPUTED_JUMP", instruction).singleOrNull()
                    when {
                        tableCases.isNotEmpty() && emitJumpTable(instruction) ->
                            lastEndsWithReturn = tableCases.map { it.first }.distinct().singleOrNull() == "UNKNOWN"
                        computed != null -> {
                            if (!sequential(instruction, computed)) appendLine("    goto " + labelSymbol(computed) + ";")
                            lastEndsWithReturn = false
                        }
                        else -> {
                            appendLine("    return;")
                            lastEndsWithReturn = true
                        }
                    }
                }
                instruction.mnemonic == "RTI" || instruction.mnemonic == "BRK" || instruction.mnemonic == "KIL" -> {
                    appendLine("    return;")
                    lastEndsWithReturn = true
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
                    append("    ").appendLine(translate(row, ramSymbols))
                    if (!sequential(instruction, next)) {
                        if (next != null) appendLine("    goto " + labelSymbol(next) + ";")
                        else {
                            appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                            appendLine("    return;")
                            lastEndsWithReturn = true
                        }
                    } else lastEndsWithReturn = false
                }
            }
        }
        if (!lastEndsWithReturn) appendLine("    return;")
        appendLine("}")
        appendLine()
    }

    private fun hardwareSymbol(address: Int): String? = when (address) {
        0x2000 -> "NES_PPUCTRL"
        0x2001 -> "NES_PPUMASK"
        0x2002 -> "NES_PPUSTATUS"
        0x2003 -> "NES_OAMADDR"
        0x2004 -> "NES_OAMDATA"
        0x2005 -> "NES_PPUSCROLL"
        0x2006 -> "NES_PPUADDR"
        0x2007 -> "NES_PPUDATA"
        0x4014 -> "NES_OAM_DMA"
        0x4015 -> "NES_APU_STATUS"
        0x4016 -> "NES_CONTROLLER_1"
        0x4017 -> "NES_APU_FRAME_COUNTER"
        else -> null
    }

    private fun cAddress(
        address: Int,
        width: Int = 4,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol> = emptyMap()
    ): String {
        hardwareSymbol(address)?.let { return it }
        ramSymbols[address and 0x07FF]?.let { return it.name }
        return if (address in 0x0000..0x07FF) "NES_RAM_" + hex(address, 4)
        else "0x" + hex(address, width) + "u"
    }

    private fun translate(
        row: Row,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol> = emptyMap()
    ): String {
        val m = row.mnemonic
        val op = row.operand
        val value = valueExpression(row.mode, op, ramSymbols)
        val address = addressExpression(row.mode, op, ramSymbols)
        val target = "0x${hex(operandValue(op).toLong(), 4)}u"
        return when (m) {
            "LDA" -> "cpu->a = $value; nes_set_nz(cpu, cpu->a);"
            "LDX" -> "cpu->x = $value; nes_set_nz(cpu, cpu->x);"
            "LDY" -> "cpu->y = $value; nes_set_nz(cpu, cpu->y);"
            "STA" -> "nes_write8(cpu, $address, cpu->a);"
            "STX" -> "nes_write8(cpu, $address, cpu->x);"
            "STY" -> "nes_write8(cpu, $address, cpu->y);"
            "ADC" -> "nes_adc(cpu, $value);"
            "SBC" -> "nes_sbc(cpu, $value);"
            "AND" -> "cpu->a = (uint8_t)(cpu->a & $value); nes_set_nz(cpu, cpu->a);"
            "ORA" -> "cpu->a = (uint8_t)(cpu->a | $value); nes_set_nz(cpu, cpu->a);"
            "EOR" -> "cpu->a = (uint8_t)(cpu->a ^ $value); nes_set_nz(cpu, cpu->a);"
            "BIT" -> "nes_bit(cpu, $value);"
            "CMP" -> "nes_compare(cpu, cpu->a, $value);"
            "CPX" -> "nes_compare(cpu, cpu->x, $value);"
            "CPY" -> "nes_compare(cpu, cpu->y, $value);"
            "INC" -> "nes_inc_mem(cpu, $address, 1);"
            "DEC" -> "nes_inc_mem(cpu, $address, -1);"
            "ASL" -> if (row.mode == "acc") "cpu->a = nes_shift_value(cpu, NES_SHIFT_ASL, cpu->a);" else "nes_shift_mem(cpu, NES_SHIFT_ASL, $address);"
            "LSR" -> if (row.mode == "acc") "cpu->a = nes_shift_value(cpu, NES_SHIFT_LSR, cpu->a);" else "nes_shift_mem(cpu, NES_SHIFT_LSR, $address);"
            "ROL" -> if (row.mode == "acc") "cpu->a = nes_shift_value(cpu, NES_SHIFT_ROL, cpu->a);" else "nes_shift_mem(cpu, NES_SHIFT_ROL, $address);"
            "ROR" -> if (row.mode == "acc") "cpu->a = nes_shift_value(cpu, NES_SHIFT_ROR, cpu->a);" else "nes_shift_mem(cpu, NES_SHIFT_ROR, $address);"
            "PHA" -> "nes_push8(cpu, cpu->a);"
            "PHP" -> "nes_push8(cpu, (uint8_t)(cpu->p | 0x30u));"
            "PLA" -> "cpu->a = nes_pop8(cpu); nes_set_nz(cpu, cpu->a);"
            "PLP" -> "cpu->p = (uint8_t)((nes_pop8(cpu) & 0xCFu) | 0x20u);"
            "TAX" -> "cpu->x = cpu->a; nes_set_nz(cpu, cpu->x);"
            "TAY" -> "cpu->y = cpu->a; nes_set_nz(cpu, cpu->y);"
            "TXA" -> "cpu->a = cpu->x; nes_set_nz(cpu, cpu->a);"
            "TYA" -> "cpu->a = cpu->y; nes_set_nz(cpu, cpu->a);"
            "TSX" -> "cpu->x = cpu->sp; nes_set_nz(cpu, cpu->x);"
            "TXS" -> "cpu->sp = cpu->x;"
            "INX" -> "cpu->x = (uint8_t)(cpu->x + 1u); nes_set_nz(cpu, cpu->x);"
            "INY" -> "cpu->y = (uint8_t)(cpu->y + 1u); nes_set_nz(cpu, cpu->y);"
            "DEX" -> "cpu->x = (uint8_t)(cpu->x - 1u); nes_set_nz(cpu, cpu->x);"
            "DEY" -> "cpu->y = (uint8_t)(cpu->y - 1u); nes_set_nz(cpu, cpu->y);"
            "CLC" -> "nes_set_flag(cpu, NES_FLAG_C, 0);"
            "SEC" -> "nes_set_flag(cpu, NES_FLAG_C, 1);"
            "CLI" -> "nes_set_flag(cpu, NES_FLAG_I, 0);"
            "SEI" -> "nes_set_flag(cpu, NES_FLAG_I, 1);"
            "CLV" -> "nes_set_flag(cpu, NES_FLAG_V, 0);"
            "CLD" -> "nes_set_flag(cpu, NES_FLAG_D, 0);"
            "SED" -> "nes_set_flag(cpu, NES_FLAG_D, 1);"
            "NOP" -> "/* no operation */"
            "SLO", "RLA", "SRE", "RRA", "SAX", "ANC", "ALR", "ARR", "XAA",
            "AHX", "TAS", "SHY", "SHX", "LAX", "LAS", "DCP", "AXS", "ISC" ->
                "nes_unofficial(cpu, \"$m\", 0x${hex(row.bytes[0].toLong(), 2)}, (uint16_t)$target);"
            else -> "/* Assembly-only: $m ${row.operand} */"
        }
    }

    private fun valueExpression(
        mode: String,
        operand: String,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol>
    ): String {
        if (mode == "imm") return "0x${hex(operandValue(operand).toLong(), 2)}"
        if (mode == "acc") return "cpu->a"
        return "nes_read8(cpu, ${addressExpression(mode, operand, ramSymbols)})"
    }

    private fun addressExpression(
        mode: String,
        operand: String,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol>
    ): String {
        val value = operandValue(operand)
        val width = if (mode.startsWith("zp") || mode == "indx" || mode == "indy") 2 else 4
        val literal = cAddress(value, width, ramSymbols)
        return when (mode) {
            "zp", "abs" -> literal
            "zpx" -> "(uint8_t)(" + literal + " + cpu->x)"
            "zpy" -> "(uint8_t)(" + literal + " + cpu->y)"
            "abx" -> "(uint16_t)(" + literal + " + cpu->x)"
            "aby" -> "(uint16_t)(" + literal + " + cpu->y)"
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
