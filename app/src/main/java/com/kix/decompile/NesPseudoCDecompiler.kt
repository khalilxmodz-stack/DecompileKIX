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
            c.appendLine("#define NES_FLAG_C 0x01u")
            c.appendLine("#define NES_FLAG_Z 0x02u")
            c.appendLine("#define NES_FLAG_I 0x04u")
            c.appendLine("#define NES_FLAG_D 0x08u")
            c.appendLine("#define NES_FLAG_V 0x40u")
            c.appendLine("#define NES_FLAG_N 0x80u")
            c.appendLine("extern uint8_t nes_read8(nes_cpu_t *, uint16_t);")
            c.appendLine("extern void nes_write8(nes_cpu_t *, uint16_t, uint8_t);")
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

        appendLine()
        appendLine("#define NES_FLAG_C 0x01u")
        appendLine("#define NES_FLAG_Z 0x02u")
        appendLine("#define NES_FLAG_I 0x04u")
        appendLine("#define NES_FLAG_D 0x08u")
        appendLine("#define NES_FLAG_V 0x40u")
        appendLine("#define NES_FLAG_N 0x80u")
        appendLine()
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

    private fun branchCondition(mnemonic: String): String = when (mnemonic) {
        "BPL" -> "((cpu->p & NES_FLAG_N) == 0u)"
        "BMI" -> "((cpu->p & NES_FLAG_N) != 0u)"
        "BVC" -> "((cpu->p & NES_FLAG_V) == 0u)"
        "BVS" -> "((cpu->p & NES_FLAG_V) != 0u)"
        "BCC" -> "((cpu->p & NES_FLAG_C) == 0u)"
        "BCS" -> "((cpu->p & NES_FLAG_C) != 0u)"
        "BNE" -> "((cpu->p & NES_FLAG_Z) == 0u)"
        "BEQ" -> "((cpu->p & NES_FLAG_Z) != 0u)"
        else -> "0"
    }

    private fun renderStructuredFunction(
        function: NesControlFlowAnalyzer.FunctionAnalysis,
        result: NesControlFlowAnalyzer.Result,
        symbols: Map<String, String>,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol>
    ): Pair<String, Int> {
        val loops = detectNaturalLoops(function, result)

        val instructions = function.instructions.sortedWith(
            compareBy<NesControlFlowAnalyzer.Instruction>({ it.bank }, { it.offset })
        )
        val instructionMap = instructions.associateBy { it.bank.toString() + ":" + it.address }
        val indexByLocation = instructions.mapIndexed { index, instruction ->
            (instruction.bank.toString() + ":" + instruction.address) to index
        }.toMap()
        val symbol = symbols[function.id] ?: functionSymbol(function.id)

        fun local(address: Int?, bank: Int): NesControlFlowAnalyzer.Instruction? {
            if (address == null) return null
            return instructionMap[bank.toString() + ":" + (address and 0xFFFF)]
        } 

        fun hasOtherIncoming(targetIndex: Int, branchIndex: Int): Boolean {
            val target = instructions[targetIndex]
            return result.flowEdges.any { edge ->
                if (edge.functionId != function.id || edge.toBank != target.bank || edge.toAddress != target.address) {
                    false
                } else {
                    val sourceIndex = indexByLocation[edge.fromBank.toString() + ":" + edge.fromAddress]
                    sourceIndex == null || sourceIndex != branchIndex
                }
            }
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

        val instructionIndex = instructions.mapIndexed { index, instruction -> instruction.key to index }.toMap()
        data class IfRegion(
            val thenStart: Int,
            val thenEndExclusive: Int,
            val elseStart: Int?,
            val elseEndExclusive: Int?,
            val mergeIndex: Int
        )

        fun hasExternalEntry(start: Int, endExclusive: Int, allowedSourceIndex: Int): Boolean {
            if (endExclusive - start <= 1) return false
            for (targetIndex in start + 1 until endExclusive) {
                val target = instructions[targetIndex]
                val incoming = result.flowEdges.filter {
                    it.functionId == function.id && it.toBank == target.bank && it.toAddress == target.address
                }
                if (incoming.any { edge ->
                        val sourceKey = instructions.firstOrNull {
                            it.bank == edge.fromBank && it.address == edge.fromAddress
                        }?.key
                        val sourceIndex = sourceKey?.let { instructionIndex[it] }
                        sourceIndex == null || (sourceIndex !in start until endExclusive && sourceIndex != allowedSourceIndex)
                    }) return true
            }
            return false
        }

        fun isStraightLine(start: Int, endExclusive: Int, allowedSourceIndex: Int): Boolean {
            if (start >= endExclusive) return false
            for (cursor in start until endExclusive) {
                val current = instructions[cursor]
                if (current.mnemonic in setOf("BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ",
                        "JMP", "RTS", "RTI", "BRK", "KIL")) return false
                if (cursor + 1 < endExclusive) {
                    val next = instructions[cursor + 1]
                    if (current.bank != next.bank ||
                        current.offset + current.bytes.size != next.offset ||
                        current.fallthrough != next.address) return false
                }
            }
            return !hasExternalEntry(start, endExclusive, allowedSourceIndex)
        }

        fun detectIfRegion(branchIndex: Int, branch: NesControlFlowAnalyzer.Instruction): IfRegion? {
            val elseOrMerge = local(branch.target, branch.bank) ?: return null
            val targetIndex = instructionIndex[elseOrMerge.key] ?: return null
            if (targetIndex <= branchIndex + 1) return null
            if (hasOtherIncoming(targetIndex, branchIndex)) return null

            // if/else: the fall-through arm ends in a forward JMP over a straight-line else arm.
            for (jumpIndex in branchIndex + 1 until targetIndex) {
                val jump = instructions[jumpIndex]
                if (jump.mnemonic != "JMP") continue
                val merge = local(jump.target, jump.bank) ?: continue
                val mergeIndex = instructionIndex[merge.key] ?: continue
                if (mergeIndex <= targetIndex) continue
                if (!isStraightLine(branchIndex + 1, jumpIndex, branchIndex)) continue
                if (!isStraightLine(targetIndex, mergeIndex, branchIndex)) continue
                return IfRegion(branchIndex + 1, jumpIndex, targetIndex, mergeIndex, mergeIndex)
            }

            // if without else: the branch skips one straight-line body.
            if (isStraightLine(branchIndex + 1, targetIndex, branchIndex)) {
                return IfRegion(branchIndex + 1, targetIndex, null, null, targetIndex)
            }
            return null
        }

        fun emitStraightLineBody(
            output: StringBuilder,
            start: Int,
            endExclusive: Int,
            indent: String
        ) {
            for (cursor in start until endExclusive) {
                val bodyInstruction = instructions[cursor]
                output.appendLine(indent + "/* 0x" + hex(bodyInstruction.address, 4) + " " +
                    bodyInstruction.mnemonic +
                    (if (bodyInstruction.operand.isBlank()) "" else " " + bodyInstruction.operand) + " */")
                if (bodyInstruction.mnemonic == "JSR") {
                    output.appendLine(indent + callStatement(bodyInstruction).trim())
                } else {
                    output.appendLine(indent + translateInstruction(bodyInstruction))
                }
            }
        }


        val output = StringBuilder()

        fun emitLoadPollingLoop(loop: NaturalLoop): Boolean {
            if (loop.endIndex != loop.startIndex + 1) return false
            val load = instructions[loop.startIndex]
            if (load.mnemonic !in setOf("LDA", "LDX", "LDY")) return false
            if (load.mode !in setOf("zp", "zpx", "zpy", "abs", "abx", "aby", "indx", "indy")) return false

            val register = when (load.mnemonic) {
                "LDA" -> "cpu->a"
                "LDX" -> "cpu->x"
                else -> "cpu->y"
            }
            val row = Row(
                bank = load.bank,
                offset = load.offset,
                base = (load.address - load.offset) and 0xFFFF,
                bytes = load.bytes,
                mnemonic = load.mnemonic,
                operand = load.operand,
                mode = load.mode
            )
            val read = "nes_read8(cpu, " + addressExpression(row.mode, row.operand, ramSymbols) + ")"
            val assigned = "(" + register + " = " + read + ")"
            val test = when (loop.branch.mnemonic) {
                "BPL" -> "((" + assigned + " & 0x80u) == 0u)"
                "BMI" -> "((" + assigned + " & 0x80u) != 0u)"
                "BNE" -> "(" + assigned + " != 0u)"
                "BEQ" -> "(" + assigned + " == 0u)"
                else -> return false
            }
            output.appendLine("    /* Polling loop: the load result is consumed only by the backward branch. */")
            output.appendLine("    while (" + test + ") { }")
            output.appendLine("    " + setNz(register))
            return true
        }

        output.appendLine("/* " + functionName(function, result) + " · " + function.id +
            " · loop-structured control-flow reconstruction */")
        output.appendLine("void " + symbol + "(nes_cpu_t *cpu) {")
        var index = 0
        var returned = false

        while (index < instructions.size) {
            val loop = loops.firstOrNull { it.startIndex == index }
            if (loop != null) {
                if (emitLoadPollingLoop(loop)) {
                    index = loop.endIndex + 1
                    returned = false
                    continue
                }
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
                output.appendLine("    } while ("+ branchCondition(loop.branch.mnemonic) + ");")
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

            val structuredIf = if (instruction.mnemonic in setOf(
                    "BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ"
                )) detectIfRegion(index, instruction) else null
            if (structuredIf != null) {
                output.appendLine("    if (!" + branchCondition(instruction.mnemonic) + ") {")
                emitStraightLineBody(output, structuredIf.thenStart, structuredIf.thenEndExclusive, "        ")
                if (structuredIf.elseStart != null && structuredIf.elseEndExclusive != null) {
                    output.appendLine("    } else {")
                    emitStraightLineBody(output, structuredIf.elseStart, structuredIf.elseEndExclusive, "        ")
                }
                output.appendLine("    }")
                index = structuredIf.mergeIndex
                returned = false
                continue
            }

            when {
                instruction.mnemonic in setOf("BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ") -> {
                    val taken = flowTargets("BRANCH_TAKEN", instruction).singleOrNull()
                    val notTaken = flowTargets("BRANCH_NOT_TAKEN", instruction).singleOrNull()
                    if (taken != null && notTaken != null) {
                        output.appendLine("    if ("+ branchCondition(instruction.mnemonic) + ") goto " +
                            labelSymbol(taken) + ";")
                        if (!sequential(instruction, notTaken)) output.appendLine("    goto " + labelSymbol(notTaken) + ";")
                        returned = false
                    } else {
                        output.appendLine("    cpu->pc = " + branchCondition(instruction.mnemonic) +
                            " ? (uint16_t)0x" + hex(instruction.target ?: 0, 4) +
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
        val ifCount = Regex("\\bif\\s*\\(").findAll(generated).count()
        val elseCount = Regex("\\belse\\b").findAll(generated).count()
        File(outputDirectory, "nes-structured-report.txt").writeText(buildString {
            appendLine("DecompileKIX · NES STRUCTURED CONTROL-FLOW REPORT")
            appendLine("Functions: " + result.functions.size)
            appendLine("Unique reachable instructions: " + NesControlFlowAnalyzer.uniqueInstructionCount(result))
            appendLine("Natural loops reconstructed as do/while: " + loops)
            appendLine("Structured if conditions emitted: " + ifCount)
            appendLine("Else branches emitted: " + elseCount)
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
                        appendLine("    if ("+ branchCondition(instruction.mnemonic) + ") goto " + labelSymbol(taken) + ";")
                        lastEndsWithReturn = false
                    } else if (taken != null && notTaken != null) {
                        appendLine("    if (" + branchCondition(instruction.mnemonic) + ") goto " + labelSymbol(taken) + ";")
                        if (!sequential(instruction, notTaken)) appendLine("    goto " + labelSymbol(notTaken) + ";")
                        lastEndsWithReturn = false
                    } else if (taken != null) {
                        appendLine("    if (" + branchCondition(instruction.mnemonic) + ") goto " + labelSymbol(taken) + ";")
                        if (!sequential(instruction, next)) {
                            appendLine("    cpu->pc = (uint16_t)0x" + hex(instruction.fallthrough ?: 0, 4) + ";")
                            appendLine("    return;")
                            lastEndsWithReturn = true
                        } else lastEndsWithReturn = false
                    } else if (notTaken != null) {
                        appendLine("    if (" + branchCondition(instruction.mnemonic) + ") {")
                        appendLine("        cpu->pc = (uint16_t)0x" + hex(instruction.target ?: 0, 4) + ";")
                        appendLine("        return;")
                        appendLine("    }")
                        if (!sequential(instruction, notTaken)) appendLine("    goto " + labelSymbol(notTaken) + ";")
                        lastEndsWithReturn = false
                    } else {
                        appendLine("    cpu->pc = " + branchCondition(instruction.mnemonic) +
                            " ? (uint16_t)0x" + hex(instruction.target ?: 0, 4) +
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

    private fun setNz(register: String): String =
        "cpu->p = (uint8_t)((cpu->p & (uint8_t)~(NES_FLAG_N | NES_FLAG_Z)) | " +
            "((" + register + " == 0u) ? NES_FLAG_Z : 0u) | (" + register + " & NES_FLAG_N));"

    private fun compareExpression(register: String, value: String): String =
        "{ uint8_t compare_left = " + register + "; uint8_t compare_right = " + value + "; " +
            "uint8_t compare_result = (uint8_t)(compare_left - compare_right); " +
            "cpu->p = (uint8_t)((cpu->p & (uint8_t)~(NES_FLAG_C | NES_FLAG_N | NES_FLAG_Z)) | " +
            "(compare_left >= compare_right ? NES_FLAG_C : 0u) | " +
            "(compare_result == 0u ? NES_FLAG_Z : 0u) | (compare_result & NES_FLAG_N)); }"

    private fun arithmeticExpression(subtract: Boolean, value: String): String {
        val right = if (subtract) "(uint8_t)~arithmetic_right" else "arithmetic_right"
        val overflow = if (subtract) {
            "(((arithmetic_old ^ arithmetic_result) & (arithmetic_old ^ arithmetic_right)) & 0x80u) != 0u"
        } else {
            "((~(arithmetic_old ^ arithmetic_right) & (arithmetic_old ^ arithmetic_result)) & 0x80u) != 0u"
        }
        return "{ uint8_t arithmetic_old = cpu->a; uint8_t arithmetic_right = " + value + "; " +
            "uint16_t arithmetic_sum = (uint16_t)arithmetic_old + (uint16_t)" + right +
            " + ((cpu->p & NES_FLAG_C) ? 1u : 0u); " +
            "uint8_t arithmetic_result = (uint8_t)arithmetic_sum; " +
            "cpu->p = (uint8_t)((cpu->p & (uint8_t)~(NES_FLAG_C | NES_FLAG_V | NES_FLAG_N | NES_FLAG_Z)) | " +
            "(arithmetic_sum > 0xFFu ? NES_FLAG_C : 0u) | (" + overflow + " ? NES_FLAG_V : 0u) | " +
            "(arithmetic_result == 0u ? NES_FLAG_Z : 0u) | (arithmetic_result & NES_FLAG_N)); " +
            "cpu->a = arithmetic_result; }"
    }

    private fun bitExpression(value: String): String =
        "{ uint8_t bit_value = " + value + "; " +
            "cpu->p = (uint8_t)((cpu->p & (uint8_t)~(NES_FLAG_N | NES_FLAG_V | NES_FLAG_Z)) | " +
            "(bit_value & (NES_FLAG_N | NES_FLAG_V)) | " +
            "((cpu->a & bit_value) == 0u ? NES_FLAG_Z : 0u)); }"

    private fun shiftExpression(mnemonic: String, address: String, accumulator: Boolean): String {
        val oldValue = if (accumulator) "cpu->a" else "nes_read8(cpu, shift_address)"
        val result = when (mnemonic) {
            "ASL" -> "(uint8_t)(shift_old << 1)"
            "LSR" -> "(uint8_t)(shift_old >> 1)"
            "ROL" -> "(uint8_t)((shift_old << 1) | shift_carry)"
            else -> "(uint8_t)((shift_old >> 1) | (shift_carry << 7))"
        }
        val carryOut = if (mnemonic == "ASL" || mnemonic == "ROL") {
            "((shift_old & 0x80u) != 0u)"
        } else {
            "((shift_old & 0x01u) != 0u)"
        }
        val destination = if (accumulator) {
            "cpu->a = shift_result;"
        } else {
            "nes_write8(cpu, shift_address, shift_result);"
        }
        val addressDeclaration = if (accumulator) "" else "uint16_t shift_address = " + address + "; "
        return "{ " + addressDeclaration +
            "uint8_t shift_old = " + oldValue + "; " +
            "uint8_t shift_carry = (cpu->p & NES_FLAG_C) ? 1u : 0u; " +
            "uint8_t shift_result = " + result + "; " +
            "cpu->p = (uint8_t)((cpu->p & (uint8_t)~(NES_FLAG_C | NES_FLAG_N | NES_FLAG_Z)) | " +
            "(" + carryOut + " ? NES_FLAG_C : 0u) | " +
            "(shift_result == 0u ? NES_FLAG_Z : 0u) | (shift_result & NES_FLAG_N)); " +
            destination + " }"
    }

    private fun translate(
        row: Row,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol> = emptyMap()
    ): String {
        val mnemonic = row.mnemonic
        val operand = row.operand
        val value = valueExpression(row.mode, operand, ramSymbols)
        val address = addressExpression(row.mode, operand, ramSymbols)
        return when (mnemonic) {
            "LDA" -> "cpu->a = " + value + "; " + setNz("cpu->a")
            "LDX" -> "cpu->x = " + value + "; " + setNz("cpu->x")
            "LDY" -> "cpu->y = " + value + "; " + setNz("cpu->y")
            "STA" -> "nes_write8(cpu, " + address + ", cpu->a);"
            "STX" -> "nes_write8(cpu, " + address + ", cpu->x);"
            "STY" -> "nes_write8(cpu, " + address + ", cpu->y);"
            "ADC" -> arithmeticExpression(false, value)
            "SBC" -> arithmeticExpression(true, value)
            "AND" -> "cpu->a = (uint8_t)(cpu->a & " + value + "); " + setNz("cpu->a")
            "ORA" -> "cpu->a = (uint8_t)(cpu->a | " + value + "); " + setNz("cpu->a")
            "EOR" -> "cpu->a = (uint8_t)(cpu->a ^ " + value + "); " + setNz("cpu->a")
            "BIT" -> bitExpression(value)
            "CMP" -> compareExpression("cpu->a", value)
            "CPX" -> compareExpression("cpu->x", value)
            "CPY" -> compareExpression("cpu->y", value)
            "INC", "DEC" -> {
                val delta = if (mnemonic == "INC") "+ 1u" else "- 1u"
                "{ uint16_t modify_address = " + address + "; " +
                    "uint8_t modify_value = (uint8_t)(nes_read8(cpu, modify_address) " + delta + "); " +
                    "nes_write8(cpu, modify_address, modify_value); " + setNz("modify_value") + " }"
            }
            "ASL", "LSR", "ROL", "ROR" ->
                shiftExpression(mnemonic, address, row.mode == "acc")
            "PHA" -> "nes_write8(cpu, (uint16_t)(0x0100u | cpu->sp), cpu->a); cpu->sp = (uint8_t)(cpu->sp - 1u);"
            "PHP" -> "nes_write8(cpu, (uint16_t)(0x0100u | cpu->sp), (uint8_t)(cpu->p | 0x30u)); cpu->sp = (uint8_t)(cpu->sp - 1u);"
            "PLA" -> "cpu->sp = (uint8_t)(cpu->sp + 1u); cpu->a = nes_read8(cpu, (uint16_t)(0x0100u | cpu->sp)); " + setNz("cpu->a")
            "PLP" -> "cpu->sp = (uint8_t)(cpu->sp + 1u); cpu->p = (uint8_t)((nes_read8(cpu, (uint16_t)(0x0100u | cpu->sp)) & 0xCFu) | 0x20u);"
            "TAX" -> "cpu->x = cpu->a; " + setNz("cpu->x")
            "TAY" -> "cpu->y = cpu->a; " + setNz("cpu->y")
            "TXA" -> "cpu->a = cpu->x; " + setNz("cpu->a")
            "TYA" -> "cpu->a = cpu->y; " + setNz("cpu->a")
            "TSX" -> "cpu->x = cpu->sp; " + setNz("cpu->x")
            "TXS" -> "cpu->sp = cpu->x;"
            "INX" -> "cpu->x = (uint8_t)(cpu->x + 1u); " + setNz("cpu->x")
            "INY" -> "cpu->y = (uint8_t)(cpu->y + 1u); " + setNz("cpu->y")
            "DEX" -> "cpu->x = (uint8_t)(cpu->x - 1u); " + setNz("cpu->x")
            "DEY" -> "cpu->y = (uint8_t)(cpu->y - 1u); " + setNz("cpu->y")
            "CLC" -> "cpu->p = (uint8_t)(cpu->p & (uint8_t)~NES_FLAG_C);"
            "SEC" -> "cpu->p = (uint8_t)(cpu->p | NES_FLAG_C);"
            "CLI" -> "cpu->p = (uint8_t)(cpu->p & (uint8_t)~NES_FLAG_I);"
            "SEI" -> "cpu->p = (uint8_t)(cpu->p | NES_FLAG_I);"
            "CLV" -> "cpu->p = (uint8_t)(cpu->p & (uint8_t)~NES_FLAG_V);"
            "CLD" -> "cpu->p = (uint8_t)(cpu->p & (uint8_t)~NES_FLAG_D);"
            "SED" -> "cpu->p = (uint8_t)(cpu->p | NES_FLAG_D);"
            "NOP" -> "/* no operation */"
            "SLO", "RLA", "SRE", "RRA", "SAX", "ANC", "ALR", "ARR", "XAA",
            "AHX", "TAS", "SHY", "SHX", "LAX", "LAS", "DCP", "AXS", "ISC" ->
                "/* Unofficial opcode is excluded by strict NES analysis. */"
            else -> "/* Assembly-only: " + mnemonic + " " + row.operand + " */"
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
            "indx" -> "(uint16_t)(nes_read8(cpu, (uint8_t)((uint8_t)$literal + cpu->x)) | ((uint16_t)nes_read8(cpu, (uint8_t)((uint8_t)$literal + cpu->x + 1u)) << 8))"
            "indy" -> "(uint16_t)((nes_read8(cpu, (uint8_t)$literal) | ((uint16_t)nes_read8(cpu, (uint8_t)((uint8_t)$literal + 1u)) << 8)) + cpu->y)"
            else -> literal
        }
    }

    private fun operandValue(operand: String): Int =
        Regex("\\$([0-9A-Fa-f]+)").find(operand)?.groupValues?.getOrNull(1)?.toIntOrNull(16) ?: 0

    private fun hex(value: Int, width: Int): String = hex(value.toLong(), width)

    private fun hex(value: Long, width: Int): String =
        java.lang.Long.toHexString(value).uppercase(Locale.ROOT).padStart(width, '0')
}
