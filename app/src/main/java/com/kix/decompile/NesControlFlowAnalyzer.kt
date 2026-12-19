package com.kix.decompile

import java.io.File
import java.util.ArrayDeque
import java.util.LinkedHashMap
import java.util.LinkedHashSet
import java.util.Locale

/** Reachability-based 6502 analysis; mapper-switched targets stay marked as candidates. */
internal object NesControlFlowAnalyzer {
    private const val BANK_BYTES = 0x4000
    private const val MAX_FUNCTIONS = 6000
    private const val MAX_INSTRUCTIONS_PER_FUNCTION = 24000
    private const val MAX_TOTAL_INSTRUCTIONS = 300000

    data class Location(val bank: Int, val offset: Int, val address: Int) {
        val key: String get() = bank.toString() + ":" + offset.toString() + ":" + address.toString()
    }

    data class Instruction(
        val bank: Int,
        val offset: Int,
        val address: Int,
        val bytes: List<Int>,
        val mnemonic: String,
        val mode: String,
        val operand: String,
        val target: Int?,
        val fallthrough: Int?
    ) {
        val key: String get() = bank.toString() + ":" + offset.toString()
    }

    data class BlockStart(val bank: Int, val address: Int)
    data class EntryPoint(val name: String, val address: Int, val candidates: List<Location>)
    data class FunctionAnalysis(
        val id: String,
        val bank: Int,
        val startAddress: Int,
        val roots: List<String>,
        val instructions: List<Instruction>,
        val blocks: List<BlockStart>,
        val endReasons: List<String>
    )
    data class CallEdge(
        val callerId: String,
        val fromBank: Int,
        val fromAddress: Int,
        val calleeId: String,
        val targetAddress: Int,
        val targetBank: Int,
        val mapping: String
    )
    data class FlowEdge(
        val functionId: String,
        val fromBank: Int,
        val fromAddress: Int,
        val toBank: Int?,
        val toAddress: Int?,
        val kind: String
    )
    data class Result(
        val mapper: Int,
        val fixedBank: Int,
        val scannedBytes: Int,
        val bankCount: Int,
        val entries: List<EntryPoint>,
        val functions: List<FunctionAnalysis>,
        val callEdges: List<CallEdge>,
        val flowEdges: List<FlowEdge>,
        val warnings: List<String>,
        val truncated: Boolean
    )

    private data class Seed(val location: Location, val reasons: MutableList<String>)
    private data class Work(
        val id: String,
        val bank: Int,
        val startAddress: Int,
        val instructions: LinkedHashMap<String, Instruction>,
        val blocks: LinkedHashMap<String, BlockStart>,
        val endReasons: LinkedHashSet<String>
    )

    private val branchMnemonics = setOf("BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ")

    fun analyze(prgBytes: ByteArray, mapper: Int, vectorBytes: ByteArray, truncated: Boolean = false): Result {
        require(prgBytes.isNotEmpty()) { "NES PRG data is empty; control-flow analysis cannot start." }
        val bankCount = (prgBytes.size + BANK_BYTES - 1) / BANK_BYTES
        val fixedBank = bankCount - 1
        val warnings = mutableListOf<String>()

        if (truncated) {
            warnings.add("PRG analysis was limited to the first 16 MiB. The original reset-vector bank may be outside the scanned prefix, so entry-point traversal was skipped.")
        }
        if (mapper != 0 && bankCount > 1) {
            warnings.add("Mapper " + mapper + " can switch PRG banks. The 0x8000-0xBFFF window is explored as candidate bank mappings; runtime mapper-register state is not emulated.")
        }
        if (mapper == 0 && bankCount > 2) {
            warnings.add("Mapper 0 normally has at most 32 KiB PRG. Additional banks are treated conservatively.")
        }

        fun bankLength(bank: Int): Int {
            val start = bank * BANK_BYTES
            return if (bank < 0 || start >= prgBytes.size) 0 else minOf(BANK_BYTES, prgBytes.size - start)
        }

        fun resolve(addressValue: Int, currentBank: Int): List<Location> {
            val address = addressValue and 0xFFFF
            if (address < 0x8000) return emptyList()
            val choices: List<Pair<Int, Int>> = if (address >= 0xC000) {
                listOf(fixedBank to (address - 0xC000))
            } else {
                val offset = address - 0x8000
                val candidates = when {
                    bankCount == 1 -> listOf(0)
                    mapper == 0 -> listOf(0)
                    currentBank in 0 until fixedBank -> listOf(currentBank)
                    else -> (0 until fixedBank).toList().ifEmpty { listOf(fixedBank) }
                }
                candidates.map { it to offset }
            }
            return choices.distinct().mapNotNull { pair ->
                val bank = pair.first
                val offset = pair.second
                if (bankLength(bank) <= offset) null else Location(bank, offset, address)
            }
        }

        fun functionId(location: Location): String =
            "B" + location.bank.toString().padStart(2, '0') + "_" +
                Integer.toHexString(location.address).uppercase(Locale.ROOT).padStart(4, '0')

        val entries = mutableListOf<EntryPoint>()
        val seeds = LinkedHashMap<String, Seed>()
        val pending = ArrayDeque<String>()

        fun addSeed(location: Location, reason: String) {
            val id = functionId(location)
            val current = seeds[id]
            if (current == null) {
                seeds[id] = Seed(location, mutableListOf(reason))
                pending.addLast(id)
            } else if (!current.reasons.contains(reason)) {
                current.reasons.add(reason)
            }
        }

        if (vectorBytes.size >= 6 && !truncated) {
            val vectorValues = listOf(
                "NMI" to u16(vectorBytes, 0),
                "RESET" to u16(vectorBytes, 2),
                "IRQ/BRK" to u16(vectorBytes, 4)
            )
            for ((name, address) in vectorValues) {
                val candidates = if (address in 0x8000..0xFFFE) resolve(address, fixedBank) else emptyList()
                entries.add(EntryPoint(name, address, candidates))
                if (candidates.isEmpty()) {
                    warnings.add(name + " vector 0x" + hex(address, 4) + " is not mapped to scanned PRG data.")
                } else {
                    if (candidates.size > 1) warnings.add(name + " vector maps to multiple possible PRG banks.")
                    candidates.forEach { addSeed(it, "vector " + name) }
                }
            }
        } else if (!truncated) {
            warnings.add("The six-byte NES interrupt vector table was unavailable.")
        }

        val workResults = LinkedHashMap<String, Work>()
        val callEdges = LinkedHashSet<CallEdge>()
        val flowEdges = LinkedHashSet<FlowEdge>()
        var totalInstructions = 0
        var reachedLimit = false

        while (pending.isNotEmpty() && workResults.size < MAX_FUNCTIONS && !reachedLimit) {
            val id = pending.removeFirst()
            if (workResults.containsKey(id)) continue
            val seed = seeds[id] ?: continue
            val work = Work(id, seed.location.bank, seed.location.address, LinkedHashMap(), LinkedHashMap(), LinkedHashSet())
            val states = ArrayDeque<Location>()
            val visited = HashSet<String>()
            states.add(seed.location)
            work.blocks[seed.location.key] = BlockStart(seed.location.bank, seed.location.address)

            while (states.isNotEmpty()) {
                if (work.instructions.size >= MAX_INSTRUCTIONS_PER_FUNCTION || totalInstructions >= MAX_TOTAL_INSTRUCTIONS) {
                    work.endReasons.add("Analysis limit reached; remaining paths were not expanded.")
                    reachedLimit = totalInstructions >= MAX_TOTAL_INSTRUCTIONS
                    break
                }

                val location = states.removeFirst()
                if (!visited.add(location.key)) continue
                val fileOffset = location.bank * BANK_BYTES + location.offset
                if (fileOffset < 0 || fileOffset >= prgBytes.size) {
                    work.endReasons.add("Execution reached an unmapped PRG address.")
                    continue
                }

                val opcode = prgBytes[fileOffset].toInt() and 0xFF
                val mnemonic = ConsoleRomAnalyzer.opcodeName(opcode)
                val mode = ConsoleRomAnalyzer.opcodeMode(opcode)
                val length = ConsoleRomAnalyzer.instructionLength(mode)
                if (location.offset + length > bankLength(location.bank)) {
                    work.endReasons.add("Instruction bytes stop at the end of a PRG bank.")
                    continue
                }

                val rawBytes = (0 until length).map { prgBytes[fileOffset + it].toInt() and 0xFF }
                val lo = rawBytes.getOrElse(1) { 0 }
                val hi = rawBytes.getOrElse(2) { 0 }
                val fallthrough = (location.address + length) and 0xFFFF
                val target = when (mode) {
                    "rel" -> {
                        val displacement = if ((lo and 0x80) != 0) lo - 0x100 else lo
                        (fallthrough + displacement) and 0xFFFF
                    }
                    "abs", "abx", "aby", "ind" -> lo or (hi shl 8)
                    else -> null
                }
                val instruction = Instruction(
                    location.bank, location.offset, location.address, rawBytes, mnemonic, mode,
                    ConsoleRomAnalyzer.formatOperand(mode, lo, hi, location.address), target, fallthrough
                )
                work.instructions[instruction.key] = instruction
                totalInstructions++

                fun enqueueAddress(address: Int, preferredBank: Int, block: Boolean) {
                    val locations = resolve(address, preferredBank)
                    if (locations.isEmpty()) work.endReasons.add("A control-flow target is outside the mapped PRG range.")
                    if (locations.size > 1) warnings.add("Ambiguous bank mapping at CPU address 0x" + hex(address, 4) + " from " + id + ".")
                    locations.forEach { next ->
                        if (block) work.blocks[next.key] = BlockStart(next.bank, next.address)
                        states.addLast(next)
                    }
                }

                when {
                    mnemonic == "RTS" -> work.endReasons.add("RTS return")
                    mnemonic == "RTI" -> work.endReasons.add("RTI interrupt return")
                    mnemonic == "BRK" -> work.endReasons.add("BRK interrupt")
                    mnemonic == "KIL" -> work.endReasons.add("KIL / CPU halt")
                    mnemonic == "JMP" && mode == "ind" -> {
                        work.endReasons.add("Indirect JMP; destination depends on runtime memory and was not guessed.")
                    }
                    mnemonic == "JMP" -> {
                        val destinations = target?.let { resolve(it, location.bank) } ?: emptyList()
                        if (destinations.isEmpty()) {
                            work.endReasons.add("JMP target is not mapped to scanned PRG.")
                        } else {
                            if (destinations.size > 1) warnings.add("JMP at 0x" + hex(location.address, 4) + " has ambiguous bank candidates.")
                            destinations.forEach { destination ->
                                flowEdges.add(FlowEdge(id, location.bank, location.address, destination.bank, destination.address, "JUMP"))
                                work.blocks[destination.key] = BlockStart(destination.bank, destination.address)
                                states.addLast(destination)
                            }
                        }
                    }
                    mnemonic == "JSR" -> {
                        val destinations = target?.let { resolve(it, location.bank) } ?: emptyList()
                        if (destinations.isEmpty()) {
                            work.endReasons.add("JSR target is not mapped to scanned PRG.")
                        } else {
                            val mapping = if (destinations.size > 1) "ambiguous switched-bank candidates" else "resolved in scanned bank"
                            destinations.forEach { destination ->
                                val calleeId = functionId(destination)
                                addSeed(destination, "JSR from " + id + " at 0x" + hex(location.address, 4))
                                callEdges.add(CallEdge(id, location.bank, location.address, calleeId, target ?: destination.address, destination.bank, mapping))
                                flowEdges.add(FlowEdge(id, location.bank, location.address, destination.bank, destination.address, "CALL"))
                            }
                        }
                        enqueueAddress(fallthrough, location.bank, true)
                    }
                    mnemonic in branchMnemonics -> {
                        target?.let { enqueueAddress(it, location.bank, true) }
                        enqueueAddress(fallthrough, location.bank, true)
                        target?.let { branchTarget ->
                            resolve(branchTarget, location.bank).forEach { destination ->
                                flowEdges.add(FlowEdge(id, location.bank, location.address, destination.bank, destination.address, "BRANCH_TAKEN"))
                            }
                        }
                        resolve(fallthrough, location.bank).forEach { destination ->
                            flowEdges.add(FlowEdge(id, location.bank, location.address, destination.bank, destination.address, "BRANCH_NOT_TAKEN"))
                        }
                    }
                    else -> enqueueAddress(fallthrough, location.bank, false)
                }
            }
            workResults[id] = work
        }

        if (pending.isNotEmpty()) warnings.add("Function count limit reached; some discovered subroutines were not expanded.")
        if (reachedLimit) warnings.add("Global instruction limit reached; analysis stopped to protect device memory and response time.")
        if (entries.none { it.candidates.isNotEmpty() } && !truncated) {
            warnings.add("No valid NMI/RESET/IRQ entry point was found. Raw linear Assembly is still preserved separately.")
        }

        val functions = workResults.values.map { work ->
            FunctionAnalysis(
                work.id, work.bank, work.startAddress,
                seeds[work.id]?.reasons?.toList() ?: emptyList(),
                work.instructions.values.sortedWith(compareBy<Instruction>({ it.bank }, { it.offset }, { it.address })),
                work.blocks.values.sortedWith(compareBy<BlockStart>({ it.bank }, { it.address })),
                work.endReasons.toList()
            )
        }.sortedWith(compareBy<FunctionAnalysis>({ it.bank }, { it.startAddress }))

        return Result(mapper, fixedBank, prgBytes.size, bankCount, entries, functions,
            callEdges.toList(), flowEdges.toList(), warnings.distinct(), truncated)
    }

    fun writeReports(result: Result, outputDirectory: File) {
        if (!outputDirectory.exists() && !outputDirectory.mkdirs()) error("Could not create NES control-flow report folder.")

        File(outputDirectory, "nes-function-report.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · NES FUNCTION ANALYSIS")
            out.appendLine("Mapper: " + result.mapper)
            out.appendLine("PRG banks scanned: " + result.bankCount)
            out.appendLine("PRG bytes scanned: " + result.scannedBytes)
            out.appendLine("Fixed upper bank: " + result.fixedBank)
            out.appendLine("Detected functions: " + result.functions.size)
            out.appendLine("Call edges: " + result.callEdges.size)
            out.appendLine("Control-flow edges: " + result.flowEdges.size)
            out.appendLine()
            out.appendLine("VECTOR ENTRY POINTS")
            result.entries.forEach { entry ->
                out.append("  ").append(entry.name).append(" = 0x").append(hex(entry.address, 4))
                if (entry.candidates.isEmpty()) out.appendLine("  [unmapped]")
                else out.appendLine("  -> " + entry.candidates.joinToString { "bank" + it.bank + ":0x" + hex(it.address, 4) })
            }
            out.appendLine()
            out.appendLine("FUNCTIONS")
            result.functions.forEach { function ->
                out.append(function.id).append("  bank=").append(function.bank.toString())
                    .append("  start=0x").append(hex(function.startAddress, 4))
                    .append("  instructions=").append(function.instructions.size.toString())
                    .append("  blocks=").append(function.blocks.size.toString()).appendLine()
                if (function.roots.isNotEmpty()) out.appendLine("    roots: " + function.roots.joinToString("; "))
                if (function.endReasons.isNotEmpty()) out.appendLine("    ends: " + function.endReasons.joinToString("; "))
                val callees = result.callEdges.filter { it.callerId == function.id }
                if (callees.isNotEmpty()) out.appendLine("    calls: " + callees.joinToString { it.calleeId })
            }
            if (result.warnings.isNotEmpty()) {
                out.appendLine()
                out.appendLine("WARNINGS / LIMITATIONS")
                result.warnings.forEach { out.appendLine("- " + it) }
            }
            out.appendLine()
            out.appendLine("Method: reachability from cartridge NMI/RESET/IRQ vectors, following direct branches, jumps, JSR calls, and fall-through paths.")
            out.appendLine("Mapper writes, indirect JMP targets, self-modifying code, interrupt timing, and data tables embedded in code are not emulated.")
            out.appendLine("Unreached bytes remain in nes-prg-disassembly.asm and nes-asm-parts/; they are not discarded.")
        }

        File(outputDirectory, "nes-control-flow.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · NES CONTROL FLOW")
            result.functions.forEach { function ->
                out.appendLine()
                out.appendLine("FUNCTION " + function.id)
                function.blocks.forEach { block -> out.appendLine("  BLOCK bank" + block.bank + " 0x" + hex(block.address, 4)) }
                result.flowEdges.filter { it.functionId == function.id }.forEach { edge ->
                    val destination = if (edge.toBank == null || edge.toAddress == null) "unresolved"
                    else "bank" + edge.toBank + ":0x" + hex(edge.toAddress, 4)
                    out.appendLine("  " + edge.kind + " bank" + edge.fromBank + ":0x" + hex(edge.fromAddress, 4) + " -> " + destination)
                }
            }
        }

        File(outputDirectory, "nes-call-graph.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · NES CALL GRAPH")
            out.appendLine("DOT-compatible edge list:")
            out.appendLine("digraph NES_CallGraph {")
            result.functions.forEach { out.appendLine("  \"" + it.id + "\";") }
            result.callEdges.forEach { edge ->
                out.appendLine("  \"" + edge.callerId + "\" -> \"" + edge.calleeId +
                    "\" [label=\"0x" + hex(edge.targetAddress, 4) + " " + edge.mapping + "\"];")
            }
            out.appendLine("}")
            out.appendLine()
            out.appendLine("Readable calls:")
            result.callEdges.forEach { edge ->
                out.appendLine(edge.callerId + " -> " + edge.calleeId + " at 0x" + hex(edge.targetAddress, 4) +
                    " (bank " + edge.targetBank + "; " + edge.mapping + ")")
            }
        }

        File(outputDirectory, "nes-control-flow.json").writeText(buildString {
            append("{\n")
            append("  \"mapper\": ").append(result.mapper).append(",\n")
            append("  \"scannedBytes\": ").append(result.scannedBytes).append(",\n")
            append("  \"fixedBank\": ").append(result.fixedBank).append(",\n")
            append("  \"entries\": [")
            append(result.entries.joinToString(",") { entry ->
                "{\"name\":\"" + jsonEscape(entry.name) + "\",\"address\":" + entry.address +
                    ",\"candidates\":[" + entry.candidates.joinToString(",") { candidate ->
                    "{\"bank\":" + candidate.bank + ",\"address\":" + candidate.address + "}"
                } + "]}"
            })
            append("],\n")
            append("  \"functions\": [")
            append(result.functions.joinToString(",") { function ->
                "{\"id\":\"" + jsonEscape(function.id) + "\",\"bank\":" + function.bank +
                    ",\"startAddress\":" + function.startAddress +
                    ",\"instructionCount\":" + function.instructions.size +
                    ",\"blockCount\":" + function.blocks.size +
                    ",\"roots\":[" + function.roots.joinToString(",") { "\"" + jsonEscape(it) + "\"" } + "]}"
            })
            append("],\n")
            append("  \"calls\": [")
            append(result.callEdges.joinToString(",") { edge ->
                "{\"caller\":\"" + jsonEscape(edge.callerId) + "\",\"callee\":\"" +
                    jsonEscape(edge.calleeId) + "\",\"targetAddress\":" + edge.targetAddress +
                    ",\"targetBank\":" + edge.targetBank + "}"
            })
            append("],\n")
            append("  \"warnings\": [")
            append(result.warnings.joinToString(",") { "\"" + jsonEscape(it) + "\"" })
            append("]\n}\n")
        }, Charsets.UTF_8)
    }

    private fun u16(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 0xFF) or ((bytes[offset + 1].toInt() and 0xFF) shl 8)

    private fun hex(value: Int, width: Int): String =
        Integer.toHexString(value and 0xFFFF).uppercase(Locale.ROOT).padStart(width, '0')

    private fun jsonEscape(value: String): String = buildString {
        value.forEach { ch ->
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch.code < 0x20) append("?") else append(ch)
            }
        }
    }
}
