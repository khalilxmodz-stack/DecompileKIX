package com.kix.decompile

import java.io.File
import java.util.ArrayDeque
import java.util.Locale

/** PlayStation 1 R3000A / MIPS-I analyzer. */
internal object PsxMipsAnalyzer {
    private const val ADDRESS_MASK = 0xFFFF_FFFFL
    private const val MAX_REACHABLE_INSTRUCTIONS = 250_000
    private const val MAX_FUNCTIONS = 8_000
    private const val MAX_PROLOGUE_CANDIDATES = 2_000

    private enum class FlowKind { NONE, CONDITIONAL, JUMP, CALL, RETURN, INDIRECT_JUMP, INDIRECT_CALL }

    private data class Instruction(
        val address: Long, val offset: Int, val word: Long,
        val mnemonic: String, val operands: String,
        val flow: FlowKind = FlowKind.NONE, val target: Long? = null,
        val branchCondition: String? = null,
        val rs: Int = 0, val rt: Int = 0, val rd: Int = 0, val immediate: Int = 0
    )

    private data class FunctionWork(
        val address: Long,
        val roots: LinkedHashSet<String> = LinkedHashSet(),
        val instructions: LinkedHashMap<Long, Instruction> = LinkedHashMap(),
        val blocks: LinkedHashSet<Long> = LinkedHashSet(),
        val endReasons: LinkedHashSet<String> = LinkedHashSet()
    )

    private data class CallEdge(val from: Long, val target: Long, val caller: Long)
    private data class FlowEdge(val from: Long, val to: Long?, val kind: String)
    private data class OverlayEvent(val address: Long, val caller: Long, val api: String, val note: String)
    private data class DiscStringReference(
        val functionAddress: Long,
        val instructionAddress: Long,
        val register: Int,
        val fileName: String
    )

    private val registerNames = arrayOf(
        "zero","at","v0","v1","a0","a1","a2","a3",
        "t0","t1","t2","t3","t4","t5","t6","t7",
        "s0","s1","s2","s3","s4","s5","s6","s7",
        "t8","t9","k0","k1","gp","sp","fp","ra"
    )

    private val gteDataRegisters = arrayOf(
        "VXY0","VZ0","VXY1","VZ1","VXY2","VZ2","RGBC","OTZ",
        "IR0","IR1","IR2","IR3","SXY0","SXY1","SXY2","SXYP",
        "SZ0","SZ1","SZ2","SZ3","RGB0","RGB1","RGB2","RES1",
        "MAC0","MAC1","MAC2","MAC3","IRGB","ORGB","LZCS","LZCR"
    )

    private val gteControlRegisters = arrayOf(
        "R11R12","R13R21","R22R23","R31R32","R33","TRX","TRY","TRZ",
        "L11L12","L13L21","L22L23","L31L32","L33","RBK","GBK","BBK",
        "LR1LR2","LR3LG1","LG2LG3","LB1LB2","LB3","RFC","GFC","BFC",
        "OFX","OFY","H","DQA","DQB","ZSF3","ZSF4","FLAG"
    )

    private val gteCommands = mapOf(
        0x01 to "RTPS", 0x06 to "NCLIP", 0x0C to "OP",
        0x10 to "DPCS", 0x11 to "INTPL", 0x12 to "MVMVA",
        0x13 to "NCDS", 0x14 to "CDP", 0x16 to "NCDT",
        0x1B to "NCCS", 0x1C to "CC", 0x1E to "NCS",
        0x20 to "NCT", 0x28 to "SQR", 0x29 to "DCPL",
        0x2A to "DPCT", 0x2D to "AVSZ3", 0x2E to "AVSZ4",
        0x30 to "RTPT", 0x3D to "GPF", 0x3E to "GPL", 0x3F to "NCCT"
    )

    private fun hex(value: Long, width: Int = 8): String =
        java.lang.Long.toHexString(value and ADDRESS_MASK).uppercase(Locale.ROOT).padStart(width, '0')

    private fun readWord(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xFF) or
            ((bytes[offset + 1].toLong() and 0xFF) shl 8) or
            ((bytes[offset + 2].toLong() and 0xFF) shl 16) or
            ((bytes[offset + 3].toLong() and 0xFF) shl 24)

    fun analyze(
        inputName: String,
        outputDirectory: File,
        bytes: ByteArray,
        loadAddress: Long,
        initialPc: Long,
        initialGp: Long,
        initialSp: Long,
        sourceRole: String = "MAIN_EXECUTABLE",
        signatureRoots: List<File> = emptyList(),
        onProgress: ((String, Int, Int) -> Unit)? = null
    ): String {
        require(bytes.size >= 4) { "PS-X EXE payload is too small to contain a MIPS instruction." }
        if (!outputDirectory.exists() && !outputDirectory.mkdirs()) {
            error("Could not create PS1 analysis output directory.")
        }
        val endAddress = (loadAddress + bytes.size.toLong()) and ADDRESS_MASK
        fun containsAddress(address: Long): Boolean =
            address >= loadAddress && address + 4L <= endAddress &&
                ((address - loadAddress) and 3L) == 0L

        val instructionCache = HashMap<Long, Instruction>()
        fun decode(address: Long): Instruction? {
            if (!containsAddress(address)) return null
            instructionCache[address]?.let { return it }
            val offset = (address - loadAddress).toInt()
            val instruction = decodeWord(address, offset, readWord(bytes, offset))
            instructionCache[address] = instruction
            return instruction
        }

        onProgress?.invoke("Loading and matching PsyQ signatures", 0, 1)
        val signatureScan = PsyqSignatureDatabase.scan(bytes, loadAddress, signatureRoots)
        onProgress?.invoke("PsyQ signature scan complete", 1, 1)
        val symbols = LinkedHashMap<Long, String>()
        signatureScan.symbols.forEach { (address, name) -> symbols[address] = name }
        val psyqFunctionNames = LinkedHashMap<Long, String>()
        signatureScan.functionEntries.forEach { (address, name) -> psyqFunctionNames[address] = name }

        val functions = LinkedHashMap<Long, FunctionWork>()
        val functionQueue = ArrayDeque<Long>()
        val queuedFunctions = HashSet<Long>()
        val callEdges = LinkedHashSet<CallEdge>()
        val flowEdges = LinkedHashSet<FlowEdge>()
        val delaySlots = HashSet<Long>()
        val warnings = LinkedHashSet<String>()
        var expandedInstructions = 0
        var nextProgressUpdate = 512
        var functionLimitHit = false
        var instructionLimitHit = false

        fun addFunction(address: Long, root: String): Boolean {
            if (!containsAddress(address)) return false
            var work = functions[address]
            if (work == null) {
                if (functions.size >= MAX_FUNCTIONS) {
                    functionLimitHit = true
                    return false
                }
                work = FunctionWork(address)
                functions[address] = work
            }
            work.roots.add(root)
            if (queuedFunctions.add(address)) functionQueue.addLast(address)
            return true
        }

        if (!containsAddress(initialPc)) {
            warnings.add(
                "PC0 0x" + hex(initialPc) + " is outside the loaded image 0x" +
                    hex(loadAddress) + "..0x" + hex(endAddress) +
                    " or is not four-byte aligned."
            )
        } else {
            addFunction(initialPc, "PS-X EXE PC0 / MAIN ENTRY")
        }

        // PsyQ signature labels can identify functions that are present but not
        // called from the primary entry path.
        psyqFunctionNames.keys.forEach { address ->
            addFunction(address, "PsyQ signature match")
        }

        fun addInstruction(work: FunctionWork, instruction: Instruction) {
            if (work.instructions.putIfAbsent(instruction.address, instruction) == null) {
                expandedInstructions++
                if (expandedInstructions >= nextProgressUpdate) {
                    if (Thread.currentThread().isInterrupted) {
                        throw InterruptedException("PS1 analysis cancelled; the original EXE and existing reports were preserved.")
                    }
                    onProgress?.invoke("Tracing PS1 MIPS R3000A control flow", expandedInstructions, MAX_REACHABLE_INSTRUCTIONS)
                    nextProgressUpdate = expandedInstructions + 512
                }
            }
        }

        fun drainFunctionQueue() {
            while (functionQueue.isNotEmpty() && expandedInstructions < MAX_REACHABLE_INSTRUCTIONS) {
                val start = functionQueue.removeFirst()
                queuedFunctions.remove(start)
                val work = functions[start] ?: continue
                val pending = ArrayDeque<Long>()
                val visited = HashSet<Long>()
                pending.addLast(start)
                while (pending.isNotEmpty() && expandedInstructions < MAX_REACHABLE_INSTRUCTIONS) {
                    var pc = pending.removeFirst() and ADDRESS_MASK
                    while (containsAddress(pc) && visited.add(pc)) {
                        val instruction = decode(pc) ?: break
                        addInstruction(work, instruction)
                        val next = (pc + 4L) and ADDRESS_MASK
                        val afterDelay = (pc + 8L) and ADDRESS_MASK

                        when (instruction.flow) {
                            FlowKind.CONDITIONAL -> {
                                val delay = decode(next)
                                if (delay != null) {
                                    addInstruction(work, delay)
                                    delaySlots.add(next)
                                    flowEdges.add(FlowEdge(pc, next, "BRANCH_DELAY_SLOT"))
                                    if (delay.flow != FlowKind.NONE) {
                                        warnings.add("Control-transfer instruction in delay slot at 0x" + hex(next) + " is architecturally unpredictable.")
                                    }
                                } else {
                                    work.endReasons.add("Branch at 0x" + hex(pc) + " has no readable delay slot.")
                                }
                                val target = instruction.target
                                if (target != null && containsAddress(target)) {
                                    work.blocks.add(target)
                                    pending.addLast(target)
                                    flowEdges.add(FlowEdge(next, target, "TAKEN_AFTER_DELAY_SLOT"))
                                } else {
                                    flowEdges.add(FlowEdge(next, target, "TAKEN_EXTERNAL_OR_UNMAPPED"))
                                }
                                if (containsAddress(afterDelay)) {
                                    work.blocks.add(afterDelay)
                                    pending.addLast(afterDelay)
                                    flowEdges.add(FlowEdge(next, afterDelay, "FALLTHROUGH_AFTER_DELAY_SLOT"))
                                }
                                break
                            }
                            FlowKind.CALL -> {
                                val delay = decode(next)
                                if (delay != null) {
                                    addInstruction(work, delay)
                                    delaySlots.add(next)
                                    flowEdges.add(FlowEdge(pc, next, "CALL_DELAY_SLOT"))
                                    if (delay.flow != FlowKind.NONE) {
                                        warnings.add("Control-transfer instruction in delay slot at 0x" + hex(next) + " is architecturally unpredictable.")
                                    }
                                }
                                val target = instruction.target
                                if (target != null) {
                                    callEdges.add(CallEdge(pc, target, start))
                                    if (containsAddress(target)) addFunction(target, "JAL from 0x" + hex(pc))
                                }
                                if (containsAddress(afterDelay)) {
                                    work.blocks.add(afterDelay)
                                    pending.addLast(afterDelay)
                                    flowEdges.add(FlowEdge(next, afterDelay, "CALL_CONTINUATION_AFTER_DELAY_SLOT"))
                                }
                                break
                            }
                            FlowKind.JUMP -> {
                                val delay = decode(next)
                                if (delay != null) {
                                    addInstruction(work, delay)
                                    delaySlots.add(next)
                                    flowEdges.add(FlowEdge(pc, next, "JUMP_DELAY_SLOT"))
                                    if (delay.flow != FlowKind.NONE) {
                                        warnings.add("Control-transfer instruction in delay slot at 0x" + hex(next) + " is architecturally unpredictable.")
                                    }
                                }
                                val target = instruction.target
                                if (target != null && containsAddress(target)) {
                                    work.blocks.add(target)
                                    pending.addLast(target)
                                    flowEdges.add(FlowEdge(next, target, "JUMP_AFTER_DELAY_SLOT"))
                                } else {
                                    flowEdges.add(FlowEdge(next, target, "JUMP_EXTERNAL_OR_UNMAPPED"))
                                    work.endReasons.add("Direct jump leaves the loaded PS-X EXE image.")
                                }
                                break
                            }
                            FlowKind.RETURN -> {
                                val delay = decode(next)
                                if (delay != null) {
                                    addInstruction(work, delay)
                                    delaySlots.add(next)
                                    flowEdges.add(FlowEdge(pc, next, "RETURN_DELAY_SLOT"))
                                }
                                work.endReasons.add("jr \$ra return (delay slot included).")
                                break
                            }
                            FlowKind.INDIRECT_JUMP -> {
                                val delay = decode(next)
                                if (delay != null) {
                                    addInstruction(work, delay)
                                    delaySlots.add(next)
                                    flowEdges.add(FlowEdge(pc, next, "INDIRECT_JUMP_DELAY_SLOT"))
                                }
                                work.endReasons.add("Indirect register jump at 0x" + hex(pc) + " could not be statically resolved.")
                                flowEdges.add(FlowEdge(next, null, "INDIRECT_JUMP_UNRESOLVED"))
                                break
                            }
                            FlowKind.INDIRECT_CALL -> {
                                val delay = decode(next)
                                if (delay != null) {
                                    addInstruction(work, delay)
                                    delaySlots.add(next)
                                    flowEdges.add(FlowEdge(pc, next, "INDIRECT_CALL_DELAY_SLOT"))
                                }
                                work.endReasons.add("jalr at 0x" + hex(pc) + " has a dynamic target.")
                                if (containsAddress(afterDelay)) pending.addLast(afterDelay)
                                break
                            }
                            FlowKind.NONE -> pc = next
                        }
                    }
                }
            }
        }

        drainFunctionQueue()

        // Recover likely unreferenced functions from the usual stack-frame prologue:
        // addiu sp,sp,-N followed by sw ra,offset(sp) within four instructions.
        val reachedStarts = HashSet<Long>()
        functions.values.forEach { work -> reachedStarts.addAll(work.instructions.keys) }
        var prologueCandidates = 0
        var offset = 0
        while (offset + 28 <= bytes.size && prologueCandidates < MAX_PROLOGUE_CANDIDATES &&
            functions.size < MAX_FUNCTIONS
        ) {
            val word = readWord(bytes, offset)
            val op = ((word ushr 26) and 0x3F).toInt()
            val rs = ((word ushr 21) and 31).toInt()
            val rt = ((word ushr 16) and 31).toInt()
            val imm = (word and 0xFFFF).toInt().toShort().toInt()
            if (op == 0x09 && rs == 29 && rt == 29 &&
                imm <= -8 && imm >= -0x4000 && (imm and 3) == 0
            ) {
                val frameSize = -imm
                var savesRa = false
                var savedCalleeRegisters = 0
                var invalidated = false
                for (lookAhead in 1..6) {
                    val nextWord = readWord(bytes, offset + lookAhead * 4)
                    val nextOp = ((nextWord ushr 26) and 0x3F).toInt()
                    val nextRs = ((nextWord ushr 21) and 31).toInt()
                    val nextRt = ((nextWord ushr 16) and 31).toInt()
                    val storeOffset = (nextWord and 0xFFFF).toInt().toShort().toInt()
                    if (nextOp == 0x2B && nextRs == 29 && storeOffset >= 0 && storeOffset < frameSize) {
                        if (nextRt == 31) savesRa = true
                        if (nextRt in 16..23 || nextRt == 30) savedCalleeRegisters++
                    }
                    if (nextOp in setOf(0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x01)) {
                        invalidated = true
                        break
                    }
                }
                val address = (loadAddress + offset.toLong()) and ADDRESS_MASK
                // A stack allocation alone is common in data. Require an RA save
                // inside the allocated frame before accepting this heuristic root.
                if (savesRa && !invalidated && address !in reachedStarts && address !in psyqFunctionNames) {
                    val root = if (savedCalleeRegisters > 0) {
                        "Unreferenced prologue heuristic (RA + callee-saved register)"
                    } else {
                        "Unreferenced prologue heuristic (RA save only; verify boundary)"
                    }
                    if (addFunction(address, root)) prologueCandidates++
                }
            }
            offset += 4
        }
        if (prologueCandidates > 0) drainFunctionQueue()

        if (functionLimitHit) warnings.add("Function safety limit reached; additional roots were omitted.")
        if (expandedInstructions >= MAX_REACHABLE_INSTRUCTIONS) {
            instructionLimitHit = true
            warnings.add("Reachable instruction safety limit reached; some paths remain unexpanded.")
        }
        if ((bytes.size and 3) != 0) warnings.add("Trailing non-instruction bytes were preserved in the raw payload.")

        val sourceTag = if (sourceRole.contains("OVERLAY", true)) "OVERLAY" else "MAIN"
        val sourceColor = if (sourceTag == "OVERLAY") "ORANGE" else "GREEN"
        val functionNames = LinkedHashMap<Long, String>()
        functions.keys.forEach { address ->
            functionNames[address] = psyqFunctionNames[address] ?: ("sub_" + hex(address))
        }

        onProgress?.invoke("Writing full MIPS Assembly listing", expandedInstructions, MAX_REACHABLE_INSTRUCTIONS)
        writeFullDisassembly(
            File(outputDirectory, "psx-disassembly.asm"),
            bytes, loadAddress, functions, delaySlots, functionNames, symbols, instructionCache
        )
        onProgress?.invoke("Writing function Assembly and pseudo-C", expandedInstructions, MAX_REACHABLE_INSTRUCTIONS)
        writeFunctionOutputs(
            outputDirectory, functions, functionNames, symbols, callEdges, flowEdges, delaySlots, sourceRole
        )
        onProgress?.invoke("Writing call graph and overlay reports", expandedInstructions, MAX_REACHABLE_INSTRUCTIONS)
        writeCallGraph(outputDirectory, functions, functionNames, callEdges)
        writeOverlayEvents(outputDirectory, bytes, loadAddress, initialGp, functions, functionNames, callEdges, sourceRole)
        writePsyqMap(outputDirectory, signatureScan, symbols, functionNames)
        writeControlFlowJson(
            outputDirectory, functions, functionNames, callEdges, flowEdges,
            delaySlots, sourceRole, signatureScan
        )

        File(outputDirectory, "psx-function-report.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · PS1 R3000A FUNCTION REPORT")
            out.appendLine("Input: " + inputName)
            out.appendLine("Source role: " + sourceRole + " [" + sourceColor + "]")
            out.appendLine("Loaded image: 0x" + hex(loadAddress) + " - 0x" + hex(endAddress))
            out.appendLine("Initial PC: 0x" + hex(initialPc) + "; initial GP: 0x" + hex(initialGp))
            out.appendLine("Initial SP: 0x" + hex(initialSp))
            out.appendLine("Functions: " + functions.size)
            out.appendLine("Reachable unique instructions: " + reachedStarts.size)
            out.appendLine("Call edges: " + callEdges.size)
            out.appendLine("Control-flow edges: " + flowEdges.size)
            out.appendLine("Branch delay slot addresses: " + delaySlots.size)
            out.appendLine("Unreferenced prologue candidates: " + prologueCandidates)
            out.appendLine("PC0 / direct JAL / PsyQ-rooted functions: " + functions.values.count { work ->
                work.roots.any { it.contains("PC0") || it.startsWith("JAL from") || it.contains("PsyQ signature") }
            })
            out.appendLine("PsyQ signatures loaded: " + signatureScan.patternCount)
            out.appendLine("PsyQ signature matches: " + signatureScan.matches)
            out.appendLine()
            out.appendLine("FUNCTIONS")
            functions.values.sortedBy { it.address }.forEach { function ->
                val name = functionNames[function.address] ?: ("sub_" + hex(function.address))
                out.append(name).append("  0x").append(hex(function.address))
                    .append("  ").append(function.instructions.size.toString())
                    .append(" instruction(s)  [").append(sourceTag).append(" / ").append(sourceColor).appendLine("]")
                if (function.roots.isNotEmpty()) out.appendLine("    roots: " + function.roots.joinToString("; "))
                if (function.endReasons.isNotEmpty()) out.appendLine("    ends: " + function.endReasons.joinToString("; "))
                callEdges.filter { it.caller == function.address }.forEach { edge ->
                    val targetName = functionNames[edge.target] ?: symbols[edge.target] ?: ("sub_" + hex(edge.target))
                    out.appendLine("    call: " + targetName + " @ 0x" + hex(edge.from))
                }
            }
            if (warnings.isNotEmpty()) {
                out.appendLine()
                out.appendLine("WARNINGS")
                warnings.forEach { out.appendLine("- " + it) }
            }
        }

        File(outputDirectory, "psx-analysis.txt").writeText(buildString {
            appendLine("DecompileKIX · PLAYSTATION 1 / PS-X EXE")
            appendLine("CPU: MIPS R3000A (32-bit little-endian, fixed 4-byte instructions)")
            appendLine("Input: " + inputName)
            appendLine("Source role: " + sourceRole + " [" + sourceColor + "]")
            appendLine("Initial PC (PC0): 0x" + hex(initialPc))
            appendLine("Initial GP (GP0): 0x" + hex(initialGp))
            appendLine("Text/load address: 0x" + hex(loadAddress))
            appendLine("Text bytes: " + bytes.size)
            appendLine("Loaded range: 0x" + hex(loadAddress) + " - 0x" + hex(endAddress))
            appendLine("Initial SP: 0x" + hex(initialSp))
            appendLine("Instruction alignment: fixed four-byte MIPS words")
            appendLine("Branch delay slots: modeled and marked in Assembly and CFG")
            appendLine("GTE: named COP2 geometry commands decoded directly")
            appendLine("Functions: " + functions.size)
            appendLine("Reachable instructions: " + reachedStarts.size)
            appendLine("Prologue candidates: " + prologueCandidates)
            appendLine("PsyQ signatures: " + signatureScan.matches + " match(es) from " + signatureScan.patternCount + " loaded pattern(s)")
            appendLine("Outputs: psx-disassembly.asm, psx-reachable-assembly.asm, psx-pseudocode.c, psx-call-graph.txt")
            appendLine("More: psx-function-report.txt, psx-control-flow.json, psx-psyq-symbols.txt, psx-overlay-events.txt")
            appendLine("Source color legend: MAIN=GREEN; OVERLAY=ORANGE.")
            appendLine("Raw executable payload remains in psx-text.bin.")
            appendLine("The output is an instruction-level reconstruction, not original source code.")
            if (instructionLimitHit) appendLine("WARNING: traversal stopped at the configured instruction safety limit.")
            warnings.forEach { appendLine("WARNING: " + it) }
        }, Charsets.UTF_8)

        onProgress?.invoke("PS1 MIPS analysis complete", expandedInstructions, MAX_REACHABLE_INSTRUCTIONS)
        return "PS1 MIPS analysis complete: " + functions.size + " function(s), " +
            reachedStarts.size + " reachable instruction(s), " + delaySlots.size +
            " delay slot(s), " + signatureScan.matches + " PsyQ match(es)."
    }

    private fun writeFullDisassembly(
        file: File,
        bytes: ByteArray,
        loadAddress: Long,
        functions: Map<Long, FunctionWork>,
        delaySlots: Set<Long>,
        functionNames: Map<Long, String>,
        symbols: Map<Long, String>,
        cache: Map<Long, Instruction>
    ) {
        val reachable = HashSet<Long>()
        val flowTargets = HashSet<Long>()
        functions.values.forEach { work ->
            reachable.addAll(work.instructions.keys)
            flowTargets.addAll(work.blocks)
            work.instructions.values.mapNotNullTo(flowTargets) { it.target }
        }
        file.bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("; DecompileKIX · PS1 MIPS R3000A / MIPS-I")
            out.appendLine("; Fixed-width 4-byte words; little-endian")
            out.appendLine("; Control-flow traversal starts at PS-X EXE PC0 and follows direct JAL/J/Jcc paths.")
            out.appendLine("; R3000 delay-slot instructions are marked and retained.")
            var offset = 0
            while (offset + 4 <= bytes.size) {
                val address = (loadAddress + offset.toLong()) and ADDRESS_MASK
                val instruction = cache[address] ?: decodeWord(address, offset, readWord(bytes, offset))
                val symbol = symbols[address]
                if (symbol != null) {
                    out.newLine()
                    out.appendLine(symbol + ":")
                } else if (functionNames.containsKey(address)) {
                    out.newLine()
                    out.appendLine(functionNames[address] + ":")
                } else if (address in flowTargets) {
                    out.newLine()
                    out.appendLine("loc_" + hex(address) + ":")
                }
                val raw = (0 until 4).joinToString(" ") {
                    hex(bytes[offset + it].toLong() and 0xFF, 2)
                }
                val status = when {
                    address in delaySlots -> "[DELAY_SLOT]"
                    address in reachable -> "[REACHABLE_CODE]"
                    else -> "[UNREACHED_WORD]"
                }
                out.append("0x").append(hex(address)).append("  ")
                    .append(raw).append("  ")
                    .append(instruction.mnemonic.padEnd(10))
                    .append(instruction.operands)
                    .append("  ; ").append(status).appendLine()
                offset += 4
            }
            if (offset < bytes.size) {
                out.newLine()
                out.appendLine("; Trailing non-word bytes are preserved as raw data:")
                while (offset < bytes.size) {
                    out.append("0x").append(hex((loadAddress + offset).toLong()))
                        .append("  .byte 0x").append(hex(bytes[offset].toLong() and 0xFF, 2)).appendLine()
                    offset++
                }
            }
            out.newLine()
            out.appendLine("; Legend: REACHABLE_CODE=traced from PC0/calls/signatures/prologues; DELAY_SLOT=R3000 instruction executed before branch/jump; UNREACHED_WORD=aligned raw word not proven to be code.")
        }
    }

    private fun writeFunctionOutputs(
        output: File,
        functions: Map<Long, FunctionWork>,
        names: Map<Long, String>,
        symbols: Map<Long, String>,
        calls: Set<CallEdge>,
        edges: Set<FlowEdge>,
        delaySlots: Set<Long>,
        sourceRole: String
    ) {
        val root = File(output, "psx-functions")
        if (!root.exists() && !root.mkdirs()) error("Could not create PS1 function output folder.")
        root.listFiles()?.filter {
            it.isFile && it.extension.lowercase(Locale.ROOT) in setOf("asm", "c")
        }?.forEach { stale ->
            if (!stale.delete()) error("Could not replace stale PS1 function output: ${stale.name}")
        }
        File(output, "psx-reachable-assembly.asm").bufferedWriter(Charsets.UTF_8).use { asm ->
            asm.appendLine("; Reachable MIPS R3000A code grouped by discovered function")
            asm.appendLine("; Source: " + sourceRole)
            functions.values.sortedBy { it.address }.forEach { function ->
                val name = names[function.address] ?: ("sub_" + hex(function.address))
                asm.newLine()
                asm.appendLine("; ===== " + name + " @ 0x" + hex(function.address) + " [" + sourceRole + "] =====")
                val branchTargets = function.blocks.toSet() +
                    function.instructions.values.mapNotNull { it.target }
                function.instructions.values.sortedBy { it.address }.forEach { instruction ->
                    if (instruction.address in branchTargets && instruction.address != function.address) {
                        asm.appendLine("loc_" + hex(instruction.address) + ":")
                    }
                    asm.append("0x").append(hex(instruction.address)).append("  ")
                        .append(hex(instruction.word, 8)).append("  ")
                        .append(instruction.mnemonic.padEnd(10))
                        .append(instruction.operands)
                        .appendLine(if (instruction.address in delaySlots) " ; [DELAY SLOT]" else "")
                }
            }
        }

        val header = buildString {
            appendLine("#ifndef DECOMPILEKIX_PSX_PSEUDOCODE_H")
            appendLine("#define DECOMPILEKIX_PSX_PSEUDOCODE_H")
            appendLine("#include <stdint.h>")
            appendLine("typedef struct { uint32_t r[32], hi, lo, pc, gte_data[32], gte_control[32]; } psx_cpu_t;")
            appendLine("static inline uint32_t psx_reg(const psx_cpu_t *cpu, unsigned i) { return i == 0 ? 0u : cpu->r[i & 31u]; }")
            appendLine("static inline void psx_set_reg(psx_cpu_t *cpu, unsigned i, uint32_t v) { if (i != 0) cpu->r[i & 31u] = v; }")
            appendLine("extern uint8_t psx_load8(psx_cpu_t *, uint32_t);")
            appendLine("extern uint16_t psx_load16(psx_cpu_t *, uint32_t);")
            appendLine("extern uint32_t psx_load32(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_store8(psx_cpu_t *, uint32_t, uint8_t);")
            appendLine("extern void psx_store16(psx_cpu_t *, uint32_t, uint16_t);")
            appendLine("extern void psx_store32(psx_cpu_t *, uint32_t, uint32_t);")
            appendLine("extern uint32_t psx_add_signed(psx_cpu_t *, uint32_t, uint32_t);")
            appendLine("extern uint32_t psx_sub_signed(psx_cpu_t *, uint32_t, uint32_t);")
            appendLine("extern void psx_execute_gte(psx_cpu_t *, uint32_t);")
            appendLine("extern int psx_gte_condition(psx_cpu_t *, int);")
            appendLine("extern void psx_execute_cop0(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_execute_memory_instruction(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_execute_multdiv(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_execute_instruction(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_call_external(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_call_indirect(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_jump_register(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_jump_absolute(psx_cpu_t *, uint32_t);")
            appendLine("extern void psx_branch_external(psx_cpu_t *, uint32_t);")
            functions.keys.sorted().forEach { address ->
                appendLine("void psx_fn_" + hex(address) + "(psx_cpu_t *cpu);")
            }
            appendLine("#endif")
        }
        File(output, "psx-pseudocode.h").writeText(header, Charsets.UTF_8)

        File(output, "psx-pseudocode.c").bufferedWriter(Charsets.UTF_8).use { c ->
            c.appendLine("/* DecompileKIX · PS1 R3000A instruction-level pseudo-C. */")
            c.appendLine("/* Delay slots are emitted before the associated branch/jump. */")
            c.appendLine("#include \"psx-pseudocode.h\"")
            c.newLine()
            functions.values.sortedBy { it.address }.forEach { function ->
                c.append(renderPseudoCFunction(function, names, calls, delaySlots, sourceRole))
                c.newLine()
            }
        }

        functions.values.sortedBy { it.address }.forEach { function ->
            val name = names[function.address] ?: ("sub_" + hex(function.address))
            val safe = name.lowercase(Locale.ROOT)
                .replace(Regex("[^a-z0-9_]+"), "_").take(70)
            File(root, safe + "_" + hex(function.address) + ".asm").bufferedWriter(Charsets.UTF_8).use { out ->
                out.appendLine("; " + name + " @ 0x" + hex(function.address) + " [" + sourceRole + "]")
                val branchTargets = function.blocks.toSet() +
                    function.instructions.values.mapNotNull { it.target }
                function.instructions.values.sortedBy { it.address }.forEach { instruction ->
                    if (instruction.address in branchTargets && instruction.address != function.address) {
                        out.appendLine("loc_" + hex(instruction.address) + ":")
                    }
                    out.append("0x").append(hex(instruction.address)).append("  ")
                        .append(hex(instruction.word, 8)).append("  ")
                        .append(instruction.mnemonic.padEnd(10))
                        .append(instruction.operands)
                        .appendLine(if (instruction.address in delaySlots) " ; [DELAY SLOT]" else "")
                }
            }
            File(root, safe + "_" + hex(function.address) + ".c").writeText(
                "#include \"../psx-pseudocode.h\"\n\n" +
                    renderPseudoCFunction(function, names, calls, delaySlots, sourceRole),
                Charsets.UTF_8
            )
        }
    }

    private fun renderPseudoCFunction(
        function: FunctionWork,
        names: Map<Long, String>,
        calls: Set<CallEdge>,
        delaySlots: Set<Long>,
        sourceRole: String
    ): String {
        val name = names[function.address] ?: ("sub_" + hex(function.address))
        val ordered = function.instructions.values.sortedBy { it.address }
        val byAddress = function.instructions
        val emitted = HashSet<Long>()
        val out = StringBuilder()
        out.appendLine("/* " + name + " @ 0x" + hex(function.address) + " | " + sourceRole + " */")
        out.appendLine("void psx_fn_" + hex(function.address) + "(psx_cpu_t *cpu) {")

        fun emitDelaySlot(instruction: Instruction) {
            val delayAddress = (instruction.address + 4L) and ADDRESS_MASK
            val delay = byAddress[delayAddress]
            if (delay != null) {
                // Emit the slot inline for this control transfer, but do not mark
                // its address globally emitted: another path may branch directly
                // to that word, where it must also have a normal instruction label.
                out.append("    /* R3000 delay slot: 0x").append(hex(delayAddress)).appendLine(" */")
                out.append("    ").append(renderBasicOperation(delay)).appendLine()
            }
        }

        var index = 0
        while (index < ordered.size) {
            val instruction = ordered[index]
            if (!emitted.add(instruction.address)) {
                index++
                continue
            }
            out.append("L_").append(hex(instruction.address)).appendLine(": ;")
            if (instruction.flow != FlowKind.NONE) {
                val fallthrough = (instruction.address + 8L) and ADDRESS_MASK
                when (instruction.flow) {
                    FlowKind.CONDITIONAL -> {
                        // R3000 evaluates the branch predicate before executing
                        // the delay-slot instruction. Save it before any slot writes.
                        val branchFlag = "branch_taken_" + hex(instruction.address)
                        out.append("    const int ").append(branchFlag).append(" = ")
                            .append(renderBranchCondition(instruction)).appendLine(";")
                        if (instruction.mnemonic == "bltzal" || instruction.mnemonic == "bgezal") {
                            out.append("    if (").append(branchFlag)
                                .append(") psx_set_reg(cpu, 31, UINT32_C(0x")
                                .append(hex(fallthrough)).appendLine("));")
                        }
                        emitDelaySlot(instruction)
                        out.append("    if (").append(branchFlag).appendLine(") {")
                        val target = instruction.target
                        if (target != null && byAddress.containsKey(target)) {
                            out.append("        goto L_").append(hex(target)).appendLine(";")
                        } else if (target != null) {
                            out.append("        psx_branch_external(cpu, UINT32_C(0x")
                                .append(hex(target)).appendLine("));")
                            out.appendLine("        return;")
                        } else {
                            out.appendLine("        return; /* unresolved branch target */")
                        }
                        out.appendLine("    }")
                        if (byAddress.containsKey(fallthrough)) {
                            out.append("    goto L_").append(hex(fallthrough)).appendLine(";")
                        } else {
                            out.appendLine("    return; /* fall-through leaves this recovered function */")
                        }
                    }
                    FlowKind.CALL -> {
                        // JAL writes the link register before the delay slot.
                        out.append("    psx_set_reg(cpu, 31, UINT32_C(0x")
                            .append(hex(fallthrough)).appendLine("));")
                        emitDelaySlot(instruction)
                        val target = instruction.target
                        if (target != null && names.containsKey(target)) {
                            out.append("    psx_fn_").append(hex(target)).appendLine("(cpu);")
                        } else if (target != null) {
                            out.append("    psx_call_external(cpu, UINT32_C(0x")
                                .append(hex(target)).appendLine("));")
                        } else {
                            out.appendLine("    /* unresolved direct call target */")
                        }
                        if (byAddress.containsKey(fallthrough)) {
                            out.append("    goto L_").append(hex(fallthrough)).appendLine(";")
                        } else {
                            out.appendLine("    return; /* continuation not recovered */")
                        }
                    }
                    FlowKind.JUMP -> {
                        emitDelaySlot(instruction)
                        val target = instruction.target
                        if (target != null && byAddress.containsKey(target)) {
                            out.append("    goto L_").append(hex(target)).appendLine(";")
                        } else if (target != null) {
                            out.append("    psx_jump_absolute(cpu, UINT32_C(0x")
                                .append(hex(target)).appendLine("));")
                            out.appendLine("    return;")
                        } else {
                            out.appendLine("    return; /* unresolved jump target */")
                        }
                    }
                    FlowKind.RETURN -> {
                        emitDelaySlot(instruction)
                        out.appendLine("    return;")
                    }
                    FlowKind.INDIRECT_JUMP -> {
                        // JR samples its target before the delay slot.
                        val jumpTarget = "jump_target_" + hex(instruction.address)
                        out.append("    const uint32_t ").append(jumpTarget)
                            .append(" = psx_reg(cpu, ").append(instruction.rs).appendLine(");")
                        emitDelaySlot(instruction)
                        if (instruction.rs == 31) out.appendLine("    return; /* jr \\$ra */")
                        else {
                            out.append("    psx_jump_register(cpu, ").append(jumpTarget).appendLine(");")
                            out.appendLine("    return; /* dynamic jump target */")
                        }
                    }
                    FlowKind.INDIRECT_CALL -> {
                        // JALR samples the target and writes rd before its delay slot.
                        val jumpTarget = "call_target_" + hex(instruction.address)
                        out.append("    const uint32_t ").append(jumpTarget)
                            .append(" = psx_reg(cpu, ").append(instruction.rs).appendLine(");")
                        out.append("    psx_set_reg(cpu, ").append(instruction.rd)
                            .append(", UINT32_C(0x").append(hex(fallthrough)).appendLine("));")
                        emitDelaySlot(instruction)
                        out.append("    psx_call_indirect(cpu, ").append(jumpTarget).appendLine(");")
                        if (byAddress.containsKey(fallthrough)) {
                            out.append("    goto L_").append(hex(fallthrough)).appendLine(";")
                        } else {
                            out.appendLine("    return; /* indirect-call continuation not recovered */")
                        }
                    }
                    FlowKind.NONE -> Unit
                }
                index++
                continue
            }
            out.append("    ").append(renderBasicOperation(instruction)).appendLine()
            index++
        }
        if (ordered.isEmpty() || ordered.last().flow !in setOf(FlowKind.RETURN, FlowKind.INDIRECT_JUMP)) {
            out.appendLine("    return;")
        }
        out.appendLine("}")
        return out.toString()
    }

    private fun renderBranchCondition(instruction: Instruction): String {
        val rs = "psx_reg(cpu, " + instruction.rs + ")"
        val rt = "psx_reg(cpu, " + instruction.rt + ")"
        return when (instruction.mnemonic) {
            "beq" -> rs + " == " + rt
            "bne" -> rs + " != " + rt
            "blez" -> "((int32_t)" + rs + " <= 0)"
            "bgtz" -> "((int32_t)" + rs + " > 0)"
            "bltz", "bltzal" -> "((int32_t)" + rs + " < 0)"
            "bgez", "bgezal" -> "((int32_t)" + rs + " >= 0)"
            "bc2t" -> "psx_gte_condition(cpu, 1)"
            "bc2f" -> "psx_gte_condition(cpu, 0)"
            else -> "0 /* unsupported branch predicate */"
        }
    }

    private fun renderBasicOperation(instruction: Instruction): String {
        val m = instruction.mnemonic
        val word = instruction.word
        val rs = instruction.rs
        val rt = instruction.rt
        val rd = instruction.rd
        val sh = ((word ushr 6) and 31).toInt()
        val imm = instruction.immediate
        fun r(index: Int) = "psx_reg(cpu, " + index + ")"
        fun set(index: Int, expression: String) =
            "psx_set_reg(cpu, " + index + ", (uint32_t)(" + expression + "));"
        val address = "(" + r(rs) + " + (uint32_t)(int32_t)" + imm + ")"
        val raw = "UINT32_C(0x" + hex(word) + ")"
        return when (m) {
            "nop" -> "/* nop */"
            "add" -> set(rd, "psx_add_signed(cpu, " + r(rs) + ", " + r(rt) + ")")
            "addu" -> set(rd, r(rs) + " + " + r(rt))
            "sub" -> set(rd, "psx_sub_signed(cpu, " + r(rs) + ", " + r(rt) + ")")
            "subu" -> set(rd, r(rs) + " - " + r(rt))
            "and" -> set(rd, r(rs) + " & " + r(rt))
            "or" -> set(rd, r(rs) + " | " + r(rt))
            "xor" -> set(rd, r(rs) + " ^ " + r(rt))
            "nor" -> set(rd, "~(" + r(rs) + " | " + r(rt) + ")")
            "slt" -> set(rd, "((int32_t)" + r(rs) + " < (int32_t)" + r(rt) + ")")
            "sltu" -> set(rd, "(" + r(rs) + " < " + r(rt) + ")")
            "addi" -> set(rt, "psx_add_signed(cpu, " + r(rs) + ", (uint32_t)(int32_t)" + imm + ")")
            "addiu" -> set(rt, r(rs) + " + (uint32_t)(int32_t)" + imm)
            "slti" -> set(rt, "((int32_t)" + r(rs) + " < " + imm + ")")
            "sltiu" -> set(rt, "(" + r(rs) + " < (uint32_t)(int32_t)" + imm + ")")
            "andi" -> set(rt, r(rs) + " & UINT32_C(0x" + hex(word and 0xFFFF, 4) + ")")
            "ori" -> set(rt, r(rs) + " | UINT32_C(0x" + hex(word and 0xFFFF, 4) + ")")
            "xori" -> set(rt, r(rs) + " ^ UINT32_C(0x" + hex(word and 0xFFFF, 4) + ")")
            "lui" -> set(rt, "(uint32_t)(UINT32_C(0x" + hex(word and 0xFFFF, 4) + ") << 16)")
            "sll" -> set(rd, r(rt) + " << " + sh)
            "srl" -> set(rd, r(rt) + " >> " + sh)
            "sra" -> set(rd, "((int32_t)" + r(rt) + " >> " + sh + ")")
            "sllv" -> set(rd, r(rt) + " << (" + r(rs) + " & 31)")
            "srlv" -> set(rd, r(rt) + " >> (" + r(rs) + " & 31)")
            "srav" -> set(rd, "((int32_t)" + r(rt) + " >> (" + r(rs) + " & 31))")
            "mfhi" -> set(rd, "cpu->hi")
            "mflo" -> set(rd, "cpu->lo")
            "mthi" -> "cpu->hi = (uint32_t)" + r(rs) + ";"
            "mtlo" -> "cpu->lo = (uint32_t)" + r(rs) + ";"
            "mult", "multu", "div", "divu" -> "psx_execute_multdiv(cpu, " + raw + ");"
            "lb" -> set(rt, "(uint32_t)(int32_t)(int8_t)psx_load8(cpu, " + address + ")")
            "lbu" -> set(rt, "psx_load8(cpu, " + address + ")")
            "lh" -> set(rt, "(uint32_t)(int32_t)(int16_t)psx_load16(cpu, " + address + ")")
            "lhu" -> set(rt, "psx_load16(cpu, " + address + ")")
            "lw" -> set(rt, "psx_load32(cpu, " + address + ")")
            "sb" -> "psx_store8(cpu, " + address + ", (uint8_t)" + r(rt) + ");"
            "sh" -> "psx_store16(cpu, " + address + ", (uint16_t)" + r(rt) + ");"
            "sw" -> "psx_store32(cpu, " + address + ", " + r(rt) + ");"
            "lwl", "lwr", "swl", "swr", "lwc0", "swc0" ->
                "psx_execute_memory_instruction(cpu, " + raw + ");"
            "mfc0", "mtc0", "rfe" -> "psx_execute_cop0(cpu, " + raw + ");"
            "mfc2", "cfc2", "mtc2", "ctc2", "lwc2", "swc2",
            "rtps", "nclip", "op", "dpcs", "intpl", "mvmva", "ncds", "cdp",
            "ncdt", "nccs", "cc", "ncs", "nct", "sqr", "dcpl", "dpct",
            "avsz3", "avsz4", "gpf", "gpl", "ncct" ->
                "psx_execute_gte(cpu, " + raw + ");"
            "syscall", "break", "teq", "tne", "tge", "tgeu", "tlt", "tltu",
            "teqi", "tnei", "tgei", "tgeiu", "tlti", "tltiu" ->
                "psx_execute_instruction(cpu, " + raw + ");"
            else -> "psx_execute_instruction(cpu, " + raw + "); /* " + m + " " + instruction.operands.replace("*/", "") + " */"
        }
    }

    private fun writeCallGraph(
        output: File,
        functions: Map<Long, FunctionWork>,
        names: Map<Long, String>,
        calls: Set<CallEdge>
    ) {
        File(output, "psx-call-graph.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · PS1 CALL GRAPH")
            out.appendLine("digraph PS1 {")
            functions.keys.sorted().forEach { address ->
                out.append("  \"").append(hex(address)).append("\" [label=\"")
                    .append(names[address] ?: ("sub_" + hex(address))).append("\\n0x")
                    .append(hex(address)).appendLine("\"];")
            }
            calls.forEach { edge ->
                out.append("  \"").append(hex(edge.caller)).append("\" -> \"")
                    .append(hex(edge.target)).append("\" [label=\"0x")
                    .append(hex(edge.from)).appendLine("\"];")
            }
            out.appendLine("}")
            out.appendLine()
            calls.forEach { edge ->
                out.append(names[edge.caller] ?: ("sub_" + hex(edge.caller)))
                    .append(" -> ").append(names[edge.target] ?: ("sub_" + hex(edge.target)))
                    .append(" @ 0x").append(hex(edge.from)).appendLine()
            }
        }
    }

    private fun writeOverlayEvents(
        output: File,
        bytes: ByteArray,
        loadAddress: Long,
        initialGp: Long,
        functions: Map<Long, FunctionWork>,
        names: Map<Long, String>,
        calls: Set<CallEdge>,
        sourceRole: String
    ) {
        val loaderApis = setOf(
            "LoadExec", "Exec", "Load", "CdRead", "CdReadSync",
            "CdSearchFile", "CdReadFile", "StSetStream"
        )
        val stringReferences = findDiscFileStringReferences(bytes, loadAddress, initialGp, functions)
        val referencesByFunction = stringReferences.groupBy { it.functionAddress }
        val events = mutableListOf<OverlayEvent>()

        calls.forEach { edge ->
            val apiName = names[edge.target]
            val loader = apiName?.let { api ->
                loaderApis.firstOrNull { api.equals(it, true) || api.startsWith(it + "_", true) }
            }
            val referencedNames = referencesByFunction[edge.caller]
                ?.map { it.fileName }?.distinct().orEmpty()
            when {
                loader != null -> events.add(
                    OverlayEvent(
                        edge.from, edge.caller, loader,
                        "Direct call to a signature-identified loader. File/destination/size arguments may still be runtime-derived."
                    )
                )
                referencedNames.isNotEmpty() -> events.add(
                    OverlayEvent(
                        edge.from, edge.caller, "UNNAMED_CALL_CANDIDATE",
                        "This function references executable/data filename string(s) and makes a direct call, but the callee has no verified PsyQ loader name. This is a heuristic, not proof of a file load."
                    )
                )
            }
        }

        File(output, "psx-overlay-events.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · PS1 DISC / OVERLAY LOAD CANDIDATES")
            out.appendLine("Analyzed source: " + sourceRole)
            out.appendLine("Static analysis only; game code is never executed.")
            out.appendLine("Filename pointer references: " + stringReferences.size)
            if (events.isEmpty()) {
                out.appendLine("No signature-identified loader call or filename-plus-call heuristic was found.")
            }
            events.forEach { event ->
                out.append("LOAD_EVENT candidate @0x").append(hex(event.address))
                    .append(" caller=").append(names[event.caller] ?: ("sub_" + hex(event.caller)))
                    .append(" api=").appendLine(event.api)
                out.appendLine("  " + event.note)
                referencesByFunction[event.caller].orEmpty().distinctBy { it.fileName }.forEach { ref ->
                    out.append("  filename xref: ").append(ref.fileName)
                        .append(" via register ").append(registerNames[ref.register])
                        .append(" at 0x").append(hex(ref.instructionAddress)).appendLine()
                }
            }

            out.newLine()
            out.appendLine("DISC FILENAME STRINGS AND REFERENCES")
            val allStrings = findDiscFileStrings(bytes)
            if (allStrings.isEmpty()) {
                out.appendLine("No recognizable .EXE/.OVL/.BIN/.DAT/.IRX/.STR/.SEQ filenames were found.")
            } else {
                allStrings.forEach { name ->
                    val refs = stringReferences.filter { it.fileName.equals(name, true) }
                    out.append("- ").append(name)
                    if (refs.isEmpty()) out.appendLine("  [embedded string; no pointer reference recovered]")
                    else {
                        out.appendLine()
                        refs.forEach { ref ->
                            out.append("    ").append(names[ref.functionAddress] ?: ("sub_" + hex(ref.functionAddress)))
                                .append(" @0x").append(hex(ref.instructionAddress))
                                .append(" uses register ").append(registerNames[ref.register]).appendLine()
                        }
                    }
                }
            }
            out.newLine()
            out.appendLine("Function source colors: MAIN executable = GREEN; separately analyzed overlay candidate = ORANGE.")
            out.appendLine("Headerless overlays still need a load address; recover it from loader arguments or game-specific metadata.")
            out.appendLine("A filename xref does not prove that the file is opened or loaded. Runtime-dependent arguments and indirect calls may remain unresolved.")
        }
    }

    private fun findDiscFileStrings(bytes: ByteArray): List<String> {
        val text = bytes.toString(Charsets.ISO_8859_1)
        val pattern = Regex("(?i)[A-Z0-9_./\\\\-]{2,48}\\.(?:EXE|OVL|OVR|BIN|DAT|IRX|STR|SEQ)(?:;1)?")
        return pattern.findAll(text).map { it.value }.distinct().take(300).toList()
    }

    private fun findDiscFileStringReferences(
        bytes: ByteArray,
        loadAddress: Long,
        initialGp: Long,
        functions: Map<Long, FunctionWork>
    ): List<DiscStringReference> {
        val text = bytes.toString(Charsets.ISO_8859_1)
        val pattern = Regex("(?i)[A-Z0-9_./\\\\-]{2,48}\\.(?:EXE|OVL|OVR|BIN|DAT|IRX|STR|SEQ)(?:;1)?")
        val stringsByAddress = LinkedHashMap<Long, String>()
        pattern.findAll(text).take(300).forEach { match ->
            val address = (loadAddress + match.range.first.toLong()) and ADDRESS_MASK
            stringsByAddress[address and 0x1FFF_FFFFL] = match.value
        }
        if (stringsByAddress.isEmpty()) return emptyList()

        val refs = LinkedHashMap<String, DiscStringReference>()
        functions.values.forEach { function ->
            val constants = HashMap<Int, Long>()
            if (initialGp != 0L) constants[28] = initialGp and ADDRESS_MASK
            function.instructions.values.sortedBy { it.address }.forEach { instruction ->
                val word = instruction.word
                val uimm = word and 0xFFFFL
                val rs = instruction.rs
                val rt = instruction.rt
                val rd = instruction.rd
                var destination = -1
                var value: Long? = null
                when (instruction.mnemonic) {
                    "lui" -> {
                        destination = rt
                        value = (uimm shl 16) and ADDRESS_MASK
                    }
                    "ori" -> {
                        destination = rt
                        value = constants[rs]?.let { (it or uimm) and ADDRESS_MASK }
                    }
                    "addiu" -> {
                        destination = rt
                        value = constants[rs]?.let { (it + instruction.immediate.toLong()) and ADDRESS_MASK }
                    }
                    "addu", "add" -> {
                        destination = rd
                        val left = constants[rs]
                        val right = constants[rt]
                        if (left != null && right != null) value = (left + right) and ADDRESS_MASK
                    }
                    "subu", "sub" -> {
                        destination = rd
                        val left = constants[rs]
                        val right = constants[rt]
                        if (left != null && right != null) value = (left - right) and ADDRESS_MASK
                    }
                    "lw" -> {
                        destination = rt
                        val base = constants[rs]
                        if (base != null) {
                            val virtualAddress = (base + instruction.immediate.toLong()) and ADDRESS_MASK
                            val physicalAddress = virtualAddress and 0x1FFF_FFFFL
                            val physicalLoadAddress = loadAddress and 0x1FFF_FFFFL
                            val memoryOffset = (physicalAddress - physicalLoadAddress).toInt()
                            if (memoryOffset >= 0 && memoryOffset <= bytes.size - 4) {
                                value = readWord(bytes, memoryOffset) and ADDRESS_MASK
                            }
                        }
                    }
                    else -> {
                        destination = when (instruction.mnemonic) {
                            "lb", "lbu", "lh", "lhu", "lwl", "lw", "lwr",
                            "slti", "sltiu", "andi", "xori", "mfc0", "mfc2", "cfc2",
                            "lwc0", "lwc1", "lwc2", "lwc3" -> rt
                            "sll", "srl", "sra", "sllv", "srlv", "srav",
                            "mfhi", "mflo", "and", "or", "xor", "nor",
                            "slt", "sltu" -> rd
                            else -> -1
                        }
                    }
                }
                if (destination >= 0) {
                    constants.remove(destination)
                    if (value != null) constants[destination] = value
                }

                constants.forEach registerLoop@ { (register, constant) ->
                    val fileName = stringsByAddress[constant and 0x1FFF_FFFFL] ?: return@registerLoop
                    val key = function.address.toString() + ":" + instruction.address.toString() +
                        ":" + register.toString() + ":" + fileName.lowercase(Locale.ROOT)
                    refs.putIfAbsent(
                        key,
                        DiscStringReference(function.address, instruction.address, register, fileName)
                    )
                }
            }
        }
        return refs.values.toList()
    }

    private fun writePsyqMap(
        output: File,
        scan: PsyqSignatureDatabase.ScanResult,
        symbols: Map<Long, String>,
        functions: Map<Long, String>
    ) {
        File(output, "psx-psyq-symbols.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · PsyQ SDK SIGNATURE MAP")
            out.appendLine("Signature patterns loaded: " + scan.patternCount)
            out.appendLine("Matched patterns: " + scan.matches)
            out.appendLine("Unique named addresses: " + symbols.size)
            out.newLine()
            symbols.toSortedMap().forEach { (address, name) ->
                out.append("0x").append(hex(address)).append("  ").append(name)
                if (functions.containsKey(address)) out.append("  [FUNCTION]")
                out.appendLine()
            }
            if (scan.patternCount == 0) {
                out.appendLine("No signature pack was bundled.")
                out.appendLine("Put JSON signature files in <project>/input/psyq-signatures/ to enable byte-pattern matching.")
                out.appendLine("Supported fields: name, sig (bytes with ?? wildcards), labels[{name,offset}].")
            }
        }
    }

    private fun writeControlFlowJson(
        output: File,
        functions: Map<Long, FunctionWork>,
        names: Map<Long, String>,
        calls: Set<CallEdge>,
        edges: Set<FlowEdge>,
        delaySlots: Set<Long>,
        sourceRole: String,
        signatures: PsyqSignatureDatabase.ScanResult
    ) {
        File(output, "psx-control-flow.json").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("{")
            out.appendLine("  \"sourceRole\": \"" + jsonEscape(sourceRole) + "\",")
            out.appendLine("  \"functionCount\": " + functions.size + ",")
            out.appendLine("  \"callCount\": " + calls.size + ",")
            out.appendLine("  \"delaySlotCount\": " + delaySlots.size + ",")
            out.appendLine("  \"psyqSignatureMatches\": " + signatures.matches + ",")
            out.append("  \"functions\": [")
            functions.values.sortedBy { it.address }.forEachIndexed { index, function ->
                if (index > 0) out.append(",")
                out.append("{\"address\":").append(function.address.toString())
                    .append(",\"name\":\"").append(jsonEscape(names[function.address] ?: ("sub_" + hex(function.address))))
                    .append("\",\"source\":\"").append(jsonEscape(sourceRole))
                    .append("\",\"color\":\"").append(if (sourceRole.contains("OVERLAY", true)) "ORANGE" else "GREEN")
                    .append("\",\"instructionCount\":").append(function.instructions.size.toString()).append("}")
            }
            out.appendLine("],")
            out.append("  \"calls\": [")
            calls.forEachIndexed { index, edge ->
                if (index > 0) out.append(",")
                out.append("{\"from\":").append(edge.from.toString())
                    .append(",\"target\":").append(edge.target.toString())
                    .append(",\"caller\":").append(edge.caller.toString()).append("}")
            }
            out.appendLine("],")
            out.append("  \"delaySlots\": [")
            delaySlots.sorted().forEachIndexed { index, address ->
                if (index > 0) out.append(",")
                out.append(address.toString())
            }
            out.appendLine("],")
            out.append("  \"edges\": [")
            edges.forEachIndexed { index, edge ->
                if (index > 0) out.append(",")
                out.append("{\"from\":").append(edge.from.toString())
                    .append(",\"to\":").append(edge.to?.toString() ?: "null")
                    .append(",\"kind\":\"").append(jsonEscape(edge.kind)).append("\"}")
            }
            out.appendLine("]")
            out.appendLine("}")
        }
    }

    private fun decodeWord(address: Long, offset: Int, word: Long): Instruction {
        val op = ((word ushr 26) and 0x3F).toInt()
        val rs = ((word ushr 21) and 31).toInt()
        val rt = ((word ushr 16) and 31).toInt()
        val rd = ((word ushr 11) and 31).toInt()
        val sh = ((word ushr 6) and 31).toInt()
        val fn = (word and 0x3F).toInt()
        val imm = (word and 0xFFFF).toInt().toShort().toInt()
        val uimm = (word and 0xFFFF).toInt()
        val jumpTarget = (((address + 4L) and 0xF0000000L) or ((word and 0x03FFFFFFL) shl 2)) and ADDRESS_MASK
        val branchTarget = (address + 4L + (imm.toLong() shl 2)) and ADDRESS_MASK
        val r = "\$" + registerNames[rs]
        val t = "\$" + registerNames[rt]
        val d = "\$" + registerNames[rd]
        val simm = if (imm < 0) "-0x" + hex((-imm).toLong()) else "0x" + hex(imm.toLong())
        val ui = "0x" + hex(uimm.toLong())
        val mem = simm + "(" + r + ")"

        fun ins(
            name: String,
            args: String = "",
            flow: FlowKind = FlowKind.NONE,
            target: Long? = null,
            condition: String? = null
        ) = Instruction(address, offset, word, name, args, flow, target, condition, rs, rt, rd, imm)

        if (word == 0L) return ins("nop")
        return when (op) {
            0x00 -> when (fn) {
                0x00 -> ins("sll", "$d, $t, $sh")
                0x02 -> ins("srl", "$d, $t, $sh")
                0x03 -> ins("sra", "$d, $t, $sh")
                0x04 -> ins("sllv", "$d, $t, $r")
                0x06 -> ins("srlv", "$d, $t, $r")
                0x07 -> ins("srav", "$d, $t, $r")
                0x08 -> ins("jr", r, if (rs == 31) FlowKind.RETURN else FlowKind.INDIRECT_JUMP)
                0x09 -> ins("jalr", "$d, $r", FlowKind.INDIRECT_CALL)
                0x0C -> ins("syscall", "0x" + hex((word ushr 6) and 0xFFFFF))
                0x0D -> ins("break", "0x" + hex((word ushr 6) and 0xFFFFF))
                0x10 -> ins("mfhi", d)
                0x11 -> ins("mthi", r)
                0x12 -> ins("mflo", d)
                0x13 -> ins("mtlo", r)
                0x18 -> ins("mult", "$r, $t")
                0x19 -> ins("multu", "$r, $t")
                0x1A -> ins("div", "$r, $t")
                0x1B -> ins("divu", "$r, $t")
                0x20 -> ins("add", "$d, $r, $t")
                0x21 -> ins("addu", "$d, $r, $t")
                0x22 -> ins("sub", "$d, $r, $t")
                0x23 -> ins("subu", "$d, $r, $t")
                0x24 -> ins("and", "$d, $r, $t")
                0x25 -> ins("or", "$d, $r, $t")
                0x26 -> ins("xor", "$d, $r, $t")
                0x27 -> ins("nor", "$d, $r, $t")
                0x2A -> ins("slt", "$d, $r, $t")
                0x2B -> ins("sltu", "$d, $r, $t")
                else -> ins(".word", "0x" + hex(word))
            }
            0x01 -> {
                val pair = when (rt) {
                    0x00 -> "bltz" to (r + " < 0")
                    0x01 -> "bgez" to (r + " >= 0")
                    0x10 -> "bltzal" to (r + " < 0")
                    0x11 -> "bgezal" to (r + " >= 0")
                    else -> null
                }
                if (pair == null) ins(".word", "0x" + hex(word))
                else ins(pair.first, r + ", 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, pair.second)
            }
            0x02 -> ins("j", "0x" + hex(jumpTarget), FlowKind.JUMP, jumpTarget)
            0x03 -> ins("jal", "0x" + hex(jumpTarget), FlowKind.CALL, jumpTarget)
            0x04 -> ins("beq", "$r, $t, 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, r + " == " + t)
            0x05 -> ins("bne", "$r, $t, 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, r + " != " + t)
            0x06 -> ins("blez", "$r, 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, r + " <= 0")
            0x07 -> ins("bgtz", "$r, 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, r + " > 0")
            0x08 -> ins("addi", "$t, $r, $simm")
            0x09 -> ins("addiu", "$t, $r, $simm")
            0x0A -> ins("slti", "$t, $r, $simm")
            0x0B -> ins("sltiu", "$t, $r, $simm")
            0x0C -> ins("andi", "$t, $r, $ui")
            0x0D -> ins("ori", "$t, $r, $ui")
            0x0E -> ins("xori", "$t, $r, $ui")
            0x0F -> ins("lui", "$t, $ui")
            0x10 -> {
                val copRs = rs
                val cop0Names = arrayOf(
                    "Index", "Random", "EntryLo", "BPC", "Context", "BDA", "PIDMASK", "DCIC",
                    "BadVaddr", "BDAM", "EntryHi", "BPCM", "Status", "Cause", "EPC", "PRId"
                )
                when {
                    copRs == 0 -> ins("mfc0", t + ", \$" + cop0Names.getOrElse(rd) { "C$rd" })
                    copRs == 4 -> ins("mtc0", t + ", \$" + cop0Names.getOrElse(rd) { "C$rd" })
                    copRs == 16 -> when (fn) {
                        0x01 -> ins("tlbr")
                        0x02 -> ins("tlbwi")
                        0x06 -> ins("tlbwr")
                        0x08 -> ins("tlbp")
                        0x10 -> ins("rfe")
                        else -> ins(".word", "0x" + hex(word) + " ; unknown COP0 operation")
                    }
                    else -> ins(".word", "0x" + hex(word) + " ; COP0")
                }
            }
            0x11 -> ins(".word", "0x" + hex(word) + " ; COP1 unavailable on retail PS1")
            0x12 -> decodeCop2(address, offset, word, rs, rt, rd, imm)
            0x13 -> ins(".word", "0x" + hex(word) + " ; COP3 unavailable")
            0x20 -> ins("lb", "$t, $mem")
            0x21 -> ins("lh", "$t, $mem")
            0x22 -> ins("lwl", "$t, $mem")
            0x23 -> ins("lw", "$t, $mem")
            0x24 -> ins("lbu", "$t, $mem")
            0x25 -> ins("lhu", "$t, $mem")
            0x26 -> ins("lwr", "$t, $mem")
            0x28 -> ins("sb", "$t, $mem")
            0x29 -> ins("sh", "$t, $mem")
            0x2A -> ins("swl", "$t, $mem")
            0x2B -> ins("sw", "$t, $mem")
            0x2E -> ins("swr", "$t, $mem")
            0x30 -> ins("lwc0", "$t, $mem")
            0x31 -> ins("lwc1", "$t, $mem")
            0x32 -> ins("lwc2", "$t, $mem")
            0x33 -> ins("lwc3", "$t, $mem")
            0x38 -> ins("swc0", "$t, $mem")
            0x39 -> ins("swc1", "$t, $mem")
            0x3A -> ins("swc2", "$t, $mem")
            0x3B -> ins("swc3", "$t, $mem")
            else -> ins(".word", "0x" + hex(word))
        }
    }

    private fun decodeCop2(
        address: Long, offset: Int, word: Long, copRs: Int, rt: Int, rd: Int, imm: Int
    ): Instruction {
        val controlCommand = (word and (1L shl 25)) != 0L
        val function = (word and 0x3F).toInt()
        if (controlCommand) {
            val name = gteCommands[function] ?: return Instruction(
                address, offset, word, ".word", "0x" + hex(word) + " ; unknown GTE command"
            )
            val sf = (word ushr 19) and 1L
            val matrix = (word ushr 17) and 3L
            val vector = (word ushr 15) and 3L
            val translation = (word ushr 13) and 3L
            val lm = (word ushr 10) and 1L
            return Instruction(
                address, offset, word, name,
                " ; sf=$sf,m=$matrix,v=$vector,cv=$translation,lm=$lm",
                rs = copRs, rt = rt, rd = rd, immediate = imm
            )
        }
        return when (copRs) {
            0 -> Instruction(address, offset, word, "mfc2", "\$" + registerNames[rt] + ", \$" + gteDataRegisters[rd])
            2 -> Instruction(address, offset, word, "cfc2", "\$" + registerNames[rt] + ", \$" + gteControlRegisters[rd])
            4 -> Instruction(address, offset, word, "mtc2", "\$" + registerNames[rt] + ", \$" + gteDataRegisters[rd])
            6 -> Instruction(address, offset, word, "ctc2", "\$" + registerNames[rt] + ", \$" + gteControlRegisters[rd])
            8 -> {
                val target = (address + 4L + (imm.toLong() shl 2)) and ADDRESS_MASK
                val taken = (rt and 1) != 0
                Instruction(
                    address, offset, word, if (taken) "bc2t" else "bc2f",
                    "0x" + hex(target), FlowKind.CONDITIONAL, target,
                    if (taken) "GTE_FLAG != 0" else "GTE_FLAG == 0",
                    copRs, rt, rd, imm
                )
            }
            else -> Instruction(address, offset, word, ".word", "0x" + hex(word) + " ; COP2")
        }
    }

    private fun jsonEscape(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\n", "\\n").replace("\r", "\\r")
}
