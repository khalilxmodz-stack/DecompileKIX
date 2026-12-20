package com.kix.decompile

import java.io.File
import java.util.ArrayDeque
import java.util.LinkedHashMap
import java.util.LinkedHashSet
import java.util.Locale

/**
 * Stateful, reachability-based 6502 analysis.
 *
 * PRG mapping is resolved from the active mapper registers, never by cloning
 * every $8000-$BFFF call target into every ROM bank. Unknown mappings remain
 * unresolved instead of creating false functions.
 */
internal object NesControlFlowAnalyzer {
    private const val BANK_16K = 0x4000
    private const val BANK_8K = 0x2000
    private const val MAX_FUNCTIONS = 1800
    private const val MAX_TOTAL_INSTRUCTIONS = 120000
    private const val MAX_STATES_PER_FUNCTION = 8192
    private const val MAX_ABSTRACT_RAM_CELLS = 128

    data class Location(val bank: Int, val offset: Int, val address: Int) : java.io.Serializable {
        val key: String get() = bank.toString() + ":" + offset.toString() + ":" + address.toString()
        val fileOffset: Int get() = bank * BANK_16K + offset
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
    ) : java.io.Serializable {
        val key: String get() = bank.toString() + ":" + offset.toString() + ":" + address.toString()
    }

    data class BlockStart(val bank: Int, val address: Int) : java.io.Serializable
    data class EntryPoint(val name: String, val address: Int, val candidates: List<Location>) : java.io.Serializable

    data class FunctionAnalysis(
        val id: String,
        val bank: Int,
        val startAddress: Int,
        val roots: List<String>,
        val instructions: List<Instruction>,
        val blocks: List<BlockStart>,
        val endReasons: List<String>
    ) : java.io.Serializable

    data class CallEdge(
        val callerId: String,
        val fromBank: Int,
        val fromAddress: Int,
        val calleeId: String,
        val targetAddress: Int,
        val targetBank: Int,
        val mapping: String
    ) : java.io.Serializable

    data class FlowEdge(
        val functionId: String,
        val fromBank: Int,
        val fromAddress: Int,
        val toBank: Int?,
        val toAddress: Int?,
        val kind: String
    ) : java.io.Serializable

    data class DataReference(
        val sourceBank: Int,
        val sourceAddress: Int,
        val targetBank: Int,
        val targetOffset: Int,
        val targetAddress: Int,
        val kind: String
    ) : java.io.Serializable

    data class HardwareAccess(
        val bank: Int,
        val instructionAddress: Int,
        val registerAddress: Int,
        val mnemonic: String,
        val access: String
    ) : java.io.Serializable

    data class BankSwitchEvent(
        val bank: Int,
        val instructionAddress: Int,
        val registerAddress: Int,
        val selectedBank: Int?,
        val value: Int?,
        val mapper: Int,
        val description: String
    ) : java.io.Serializable

    data class Result(
        val mapper: Int,
        val scannedBytes: Int,
        val bankCount: Int,
        val entries: List<EntryPoint>,
        val functions: List<FunctionAnalysis>,
        val callEdges: List<CallEdge>,
        val flowEdges: List<FlowEdge>,
        val dataReferences: List<DataReference>,
        val hardwareAccesses: List<HardwareAccess>,
        val bankSwitches: List<BankSwitchEvent>,
        val warnings: List<String>,
        val truncated: Boolean
    ) : java.io.Serializable

    private data class MapperState(
        val uxromBank: Int? = 0,
        val mmc1Control: Int = 0x0C,
        val mmc1PrgBank: Int = 0,
        val mmc1Shift: Int? = 0x10,
        val mmc3Select: Int = 0,
        val mmc3Registers: List<Int?> = List(8) { 0 },
        val mmc3PrgMode: Boolean = false,
        val axromBank: Int? = 0
    )

    private data class CpuFacts(
        val a: Int? = null,
        val x: Int? = null,
        val y: Int? = null,
        val ram: Map<Int, Int> = emptyMap(),
        val pushedBytes: List<Int?> = emptyList()
    )

    private data class ExecutionState(
        val location: Location,
        val mapper: MapperState,
        val cpu: CpuFacts
    )

    private data class FunctionTask(val functionId: String, val state: ExecutionState)

    private data class Work(
        val id: String,
        val bank: Int,
        val startAddress: Int,
        val instructions: LinkedHashMap<String, Instruction> = LinkedHashMap(),
        val blocks: LinkedHashMap<String, BlockStart> = LinkedHashMap(),
        val endReasons: LinkedHashSet<String> = LinkedHashSet(),
        val roots: LinkedHashSet<String> = LinkedHashSet(),
        val visited: HashSet<ExecutionState> = HashSet(),
        // States reaching the same PC/mapper/call-stack context are joined.
        // Disagreeing constants are widened to unknown instead of multiplying paths.
        val incomingStates: LinkedHashMap<String, ExecutionState> = LinkedHashMap()
    )

    private data class CallSite(
        val callerId: String,
        val fromBank: Int,
        val fromAddress: Int,
        val calleeId: String,
        val returnAddress: Int
    )

    private data class ReturnEffect(val mapper: MapperState, val cpu: CpuFacts)

    private val branchMnemonics = setOf("BPL", "BMI", "BVC", "BVS", "BCC", "BCS", "BNE", "BEQ")
    private val storeMnemonics = setOf("STA", "STX", "STY", "SAX", "AHX", "TAS", "SHX", "SHY")
    private val rmwMnemonics = setOf("INC", "DEC", "ASL", "LSR", "ROL", "ROR", "SLO", "RLA", "SRE", "RRA", "DCP", "ISC")

    fun analyze(
        prgBytes: ByteArray,
        mapper: Int,
        vectorBytes: ByteArray,
        truncated: Boolean = false,
        allowUnofficialOpcodes: Boolean = false,
        onProgress: ((String, Int, Int) -> Unit)? = null
    ): Result {
        require(prgBytes.isNotEmpty()) { "NES PRG data is empty; control-flow analysis cannot start." }

        val bankCount = (prgBytes.size + BANK_16K - 1) / BANK_16K
        val warnings = LinkedHashSet<String>()
        val initialMapper = MapperState()
        val entries = mutableListOf<EntryPoint>()
        val works = LinkedHashMap<String, Work>()
        val tasks = ArrayDeque<FunctionTask>()
        val queuedTasks = HashSet<FunctionTask>()

        fun abstractStateKey(state: ExecutionState): String =
            state.location.key + "|" + state.mapper.toString() + "|" +
                state.cpu.pushedBytes.joinToString(",")

        fun joinCpuFacts(left: CpuFacts, right: CpuFacts): CpuFacts {
            val sharedRam = left.ram.filter { (address, value) -> right.ram[address] == value }
            return CpuFacts(
                a = if (left.a == right.a) left.a else null,
                x = if (left.x == right.x) left.x else null,
                y = if (left.y == right.y) left.y else null,
                ram = sharedRam,
                pushedBytes = left.pushedBytes
            )
        }

        fun enqueueTask(task: FunctionTask) {
            val work = works[task.functionId] ?: return
            val key = abstractStateKey(task.state)
            val previous = work.incomingStates[key]
            val joined = if (previous == null) task.state else
                previous.copy(cpu = joinCpuFacts(previous.cpu, task.state.cpu))
            if (previous != null && joined == previous) return
            work.incomingStates[key] = joined
            val mergedTask = FunctionTask(task.functionId, joined)
            if (queuedTasks.add(mergedTask)) tasks.addLast(mergedTask)
        }
        val callEdges = LinkedHashSet<CallEdge>()
        val flowEdges = LinkedHashSet<FlowEdge>()
        val dataReferences = LinkedHashSet<DataReference>()
        val hardwareAccesses = LinkedHashSet<HardwareAccess>()
        val bankSwitches = LinkedHashSet<BankSwitchEvent>()
        val callSites = LinkedHashMap<String, MutableList<CallSite>>()
        val returnEffects = LinkedHashMap<String, MutableSet<ReturnEffect>>()
        val decodedInstructionKeys = HashSet<Int>()
        var totalInstructions = 0
        var globalLimitReached = false

        if (truncated) {
            warnings.add("The PRG was truncated to the first 16 MiB for analysis. Results are partial; the actual final fixed bank may not be present.")
        }
        when (mapper) {
            0 -> if (bankCount > 2) warnings.add("Mapper 0 normally maps one or two 16 KiB PRG banks; extra banks were found and handled conservatively.")
            1 -> warnings.add("MMC1 mapper detected: PRG mode and serial bank-register writes are tracked. CHR banking and PRG-RAM state are not emulated.")
            2 -> warnings.add("UxROM / Mapper 2 detected: 0x8000-0xBFFF follows the active bank register and 0xC000-0xFFFF remains fixed. Initial switchable bank 0 is an explicit hardware-startup assumption until the first write.")
            3 -> warnings.add("CNROM / Mapper 3 detected: PRG mapping is treated as NROM; writes affect CHR banks and are not mistaken for PRG bank switches.")
            4 -> warnings.add("MMC3 / Mapper 4 detected: R6/R7 and PRG mode writes are tracked at 8 KiB granularity. IRQ and CHR registers are outside this pass.")
            7 -> warnings.add("AxROM / Mapper 7 detected: 32 KiB PRG bank writes are tracked.")
            else -> warnings.add("Mapper $mapper is not yet modeled. Fixed upper-bank code may be analyzed, but switchable PRG targets are left unresolved rather than duplicated across all banks.")
        }

        fun physicalLocation(absoluteOffset: Int, address: Int): Location? {
            if (absoluteOffset < 0 || absoluteOffset >= prgBytes.size) return null
            return Location(absoluteOffset / BANK_16K, absoluteOffset % BANK_16K, address and 0xFFFF)
        }

        fun mapAddress(addressValue: Int, state: MapperState): Location? {
            val address = addressValue and 0xFFFF
            if (address < 0x8000) return null
            val bank16Count = bankCount.coerceAtLeast(1)

            fun map16(bankValue: Int, cpuAddress: Int): Location? {
                val bank = Math.floorMod(bankValue, bank16Count)
                val within = if (cpuAddress >= 0xC000) cpuAddress - 0xC000 else cpuAddress - 0x8000
                return physicalLocation(bank * BANK_16K + within, cpuAddress)
            }

            return when (mapper) {
                0, 3 -> {
                    if (bank16Count == 1) map16(0, address)
                    else map16(if (address >= 0xC000) 1 else 0, address)
                }
                2 -> {
                    if (address >= 0xC000) map16(bank16Count - 1, address)
                    else state.uxromBank?.let { map16(it, address) }
                }
                1 -> {
                    val mode = (state.mmc1Control ushr 2) and 3
                    val selected = state.mmc1PrgBank and 0x0F
                    when (mode) {
                        0, 1 -> {
                            val base = selected and 0x0E
                            map16(base + if (address >= 0xC000) 1 else 0, address)
                        }
                        2 -> map16(if (address >= 0xC000) selected else 0, address)
                        else -> map16(if (address >= 0xC000) bank16Count - 1 else selected, address)
                    }
                }
                4 -> {
                    val bank8Count = ((prgBytes.size + BANK_8K - 1) / BANK_8K).coerceAtLeast(1)
                    val last = bank8Count - 1
                    val secondLast = (bank8Count - 2).coerceAtLeast(0)
                    val r6 = state.mmc3Registers[6]
                    val r7 = state.mmc3Registers[7]
                    val slot = (address - 0x8000) / BANK_8K
                    val selected8k = when (slot) {
                        0 -> if (state.mmc3PrgMode) secondLast else r6
                        1 -> r7
                        2 -> if (state.mmc3PrgMode) r6 else secondLast
                        else -> last
                    } ?: return null
                    val absolute = Math.floorMod(selected8k, bank8Count) * BANK_8K + (address and 0x1FFF)
                    physicalLocation(absolute, address)
                }
                7 -> {
                    val selected = state.axromBank ?: return null
                    val pairBase = (selected and 7) * 2
                    map16(pairBase + if (address >= 0xC000) 1 else 0, address)
                }
                else -> {
                    if (address >= 0xC000) map16(bank16Count - 1, address) else null
                }
            }
        }

        fun readMemory(addressValue: Int, state: ExecutionState): Int? {
            val address = addressValue and 0xFFFF
            if (address < 0x2000) return state.cpu.ram[address and 0x07FF]
            if (address >= 0x8000) {
                val mapped = mapAddress(address, state.mapper) ?: return null
                return prgBytes.getOrNull(mapped.fileOffset)?.toInt()?.and(0xFF)
            }
            return null
        }

        fun functionId(location: Location): String =
            "B" + location.bank.toString().padStart(2, '0') + "_" +
                Integer.toHexString(location.address).uppercase(Locale.ROOT).padStart(4, '0')

        fun addTask(location: Location, mapperState: MapperState, facts: CpuFacts, reason: String): String? {
            val id = functionId(location)
            var work = works[id]
            if (work == null) {
                if (works.size >= MAX_FUNCTIONS) {
                    warnings.add("Function safety limit ($MAX_FUNCTIONS) reached; additional function roots were left unresolved.")
                    return null
                }
                work = Work(id, location.bank, location.address)
                works[id] = work
            }
            if (reason !in work.roots) work.roots.add(reason)
            enqueueTask(FunctionTask(id, ExecutionState(location, mapperState, facts)))
            return id
        }

        fun propagateReturn(site: CallSite, effect: ReturnEffect) {
            val destination = mapAddress(site.returnAddress, effect.mapper)
            if (destination == null) {
                works[site.callerId]?.endReasons?.add(
                    "Return from " + site.calleeId + " remapped $"
                        + Integer.toHexString(site.returnAddress).uppercase(Locale.ROOT) +
                        " to an unresolved PRG bank."
                )
                return
            }
            flowEdges.add(FlowEdge(site.callerId, site.fromBank, site.fromAddress,
                destination.bank, destination.address, "CALL_RETURN"))
            enqueueTask(FunctionTask(
                site.callerId,
                ExecutionState(destination, effect.mapper, effect.cpu)
            ))
        }

        fun addReturnEffect(functionId: String, mapperState: MapperState, facts: CpuFacts) {
            val effect = ReturnEffect(mapperState, facts)
            val effects = returnEffects.getOrPut(functionId) { LinkedHashSet() }
            if (effects.add(effect)) {
                callSites[functionId]?.forEach { site -> propagateReturn(site, effect) }
            }
        }

        fun operandBase(instruction: Instruction): Int? {
            val lo = instruction.bytes.getOrNull(1) ?: return if (instruction.mode == "imp" || instruction.mode == "acc") null else null
            val hi = instruction.bytes.getOrElse(2) { 0 }
            return when (instruction.mode) {
                "zp", "zpx", "zpy", "indx", "indy" -> lo
                "abs", "abx", "aby", "ind" -> lo or (hi shl 8)
                else -> null
            }
        }

        fun effectiveAddress(instruction: Instruction, state: ExecutionState): Int? {
            val lo = instruction.bytes.getOrNull(1) ?: return null
            val hi = instruction.bytes.getOrElse(2) { 0 }
            val base = lo or (hi shl 8)
            return when (instruction.mode) {
                "zp" -> lo
                "zpx" -> (lo + (state.cpu.x ?: return null)) and 0xFF
                "zpy" -> (lo + (state.cpu.y ?: return null)) and 0xFF
                "abs" -> base
                "abx" -> (base + (state.cpu.x ?: return null)) and 0xFFFF
                "aby" -> (base + (state.cpu.y ?: return null)) and 0xFFFF
                "indx" -> {
                    val pointer = (lo + (state.cpu.x ?: return null)) and 0xFF
                    val low = readMemory(pointer, state) ?: return null
                    val high = readMemory((pointer + 1) and 0xFF, state) ?: return null
                    low or (high shl 8)
                }
                "indy" -> {
                    val low = readMemory(lo, state) ?: return null
                    val high = readMemory((lo + 1) and 0xFF, state) ?: return null
                    ((low or (high shl 8)) + (state.cpu.y ?: return null)) and 0xFFFF
                }
                else -> null
            }
        }

        fun operandValue(instruction: Instruction, state: ExecutionState): Int? {
            return when (instruction.mode) {
                "imm" -> instruction.bytes.getOrNull(1)
                else -> effectiveAddress(instruction, state)?.let { readMemory(it, state) }
            }
        }

        fun storedValue(instruction: Instruction, facts: CpuFacts): Int? = when (instruction.mnemonic) {
            "STA" -> facts.a
            "STX" -> facts.x
            "STY" -> facts.y
            "SAX" -> if (facts.a != null && facts.x != null) facts.a and facts.x else null
            else -> null
        }

        fun updateCpuFacts(instruction: Instruction, state: ExecutionState): CpuFacts {
            val old = state.cpu
            var a = old.a
            var x = old.x
            var y = old.y
            var ram = old.ram
            var stack = old.pushedBytes
            val value = operandValue(instruction, state)

            when (instruction.mnemonic) {
                "LDA" -> a = value
                "LDX" -> x = value
                "LDY" -> y = value
                "TAX" -> x = a
                "TAY" -> y = a
                "TXA" -> a = x
                "TYA" -> a = y
                "TSX" -> x = null // The hardware stack pointer is not part of this abstract stack model.
                "TXS" -> Unit
                "INX" -> x = x?.let { (it + 1) and 0xFF }
                "DEX" -> x = x?.let { (it - 1) and 0xFF }
                "INY" -> y = y?.let { (it + 1) and 0xFF }
                "DEY" -> y = y?.let { (it - 1) and 0xFF }
                "AND" -> if (instruction.mode == "imm") a = if (a != null) a and (value ?: 0) else null
                "ORA" -> if (instruction.mode == "imm") a = if (a != null) a or (value ?: 0) else null
                "EOR" -> if (instruction.mode == "imm") a = if (a != null) a xor (value ?: 0) else null
                "ADC", "SBC" -> a = null
                "PHA" -> stack = (stack + a).takeLast(16)
                "PHP" -> stack = (stack + null).takeLast(16)
                "PLA" -> {
                    a = stack.lastOrNull()
                    if (stack.isNotEmpty()) stack = stack.dropLast(1)
                }
                "PLP" -> if (stack.isNotEmpty()) stack = stack.dropLast(1)
            }

            if (instruction.mnemonic in storeMnemonics) {
                val address = effectiveAddress(instruction, state)
                val stored = storedValue(instruction, old)
                if (address != null && address < 0x2000) {
                    val key = address and 0x07FF
                    val updated = LinkedHashMap(ram)
                    if (stored == null) updated.remove(key) else updated[key] = stored and 0xFF
                    while (updated.size > MAX_ABSTRACT_RAM_CELLS) {
                        val first = updated.keys.firstOrNull() ?: break
                        updated.remove(first)
                    }
                    ram = updated
                }
            }
            return CpuFacts(a, x, y, ram, stack)
        }

        fun applyMapperWrite(
            mapperState: MapperState,
            address: Int?,
            value: Int?
        ): MapperState {
            if (address == null || address !in 0x8000..0xFFFF) return mapperState
            return when (mapper) {
                2 -> mapperState.copy(uxromBank = value?.let {
                    val count = bankCount.coerceAtLeast(1)
                    val mask = Integer.highestOneBit(count - 1).let { highest -> if (highest == 0) 0 else (highest shl 1) - 1 }
                    val selected = it and mask
                    if (selected < count) selected else null
                })
                1 -> {
                    if (value == null) {
                        mapperState.copy(mmc1Shift = null)
                    } else if ((value and 0x80) != 0) {
                        mapperState.copy(
                            mmc1Shift = 0x10,
                            mmc1Control = mapperState.mmc1Control or 0x0C
                        )
                    } else {
                        val shift = mapperState.mmc1Shift ?: return mapperState
                        val complete = (shift and 1) != 0
                        val nextShift = (shift ushr 1) or ((value and 1) shl 4)
                        if (!complete) {
                            mapperState.copy(mmc1Shift = nextShift)
                        } else {
                            val registerValue = nextShift and 0x1F
                            val updated = when (address and 0xE000) {
                                0x8000 -> mapperState.copy(mmc1Control = registerValue)
                                0xE000 -> mapperState.copy(mmc1PrgBank = registerValue and 0x0F)
                                else -> mapperState // CHR0 / CHR1 are not PRG mapping registers.
                            }
                            updated.copy(mmc1Shift = 0x10)
                        }
                    }
                }
                4 -> {
                    when {
                        address in 0x8000..0x9FFF && (address and 1) == 0 ->
                            mapperState.copy(mmc3Select = value?.and(7) ?: mapperState.mmc3Select,
                                mmc3PrgMode = value?.let { (it and 0x40) != 0 } ?: mapperState.mmc3PrgMode)
                        address in 0x8000..0x9FFF && (address and 1) == 1 -> {
                            if (value == null) mapperState
                            else {
                                val updated = mapperState.mmc3Registers.toMutableList()
                                updated[mapperState.mmc3Select and 7] = value and 0xFF
                                mapperState.copy(mmc3Registers = updated)
                            }
                        }
                        else -> mapperState
                    }
                }
                7 -> mapperState.copy(axromBank = value?.and(7))
                else -> mapperState
            }
        }

        fun mapperDescription(mapperState: MapperState): Pair<Int?, String> = when (mapper) {
            2 -> mapperState.uxromBank to ("UxROM selected 16 KiB bank " + (mapperState.uxromBank?.toString() ?: "unknown"))
            1 -> mapperState.mmc1PrgBank to ("MMC1 PRG bank register " + mapperState.mmc1PrgBank + ", mode " + ((mapperState.mmc1Control ushr 2) and 3))
            4 -> mapperState.mmc3Registers[6] to ("MMC3 R6=" + (mapperState.mmc3Registers[6]?.toString() ?: "?") +
                " R7=" + (mapperState.mmc3Registers[7]?.toString() ?: "?") + " mode=" + mapperState.mmc3PrgMode)
            7 -> mapperState.axromBank to ("AxROM 32 KiB bank " + (mapperState.axromBank?.toString() ?: "unknown"))
            else -> null to "Mapper $mapper has no PRG bank-write model."
        }

        fun addDataAndHardwareReference(instruction: Instruction, state: ExecutionState) {
            val base = operandBase(instruction) ?: return
            if (base in 0x2000..0x4017) {
                val access = when {
                    instruction.mnemonic in storeMnemonics || instruction.mnemonic in rmwMnemonics -> "WRITE"
                    else -> "READ"
                }
                hardwareAccesses.add(HardwareAccess(
                    instruction.bank, instruction.address, base, instruction.mnemonic, access
                ))
            }
            if (base >= 0x8000 && instruction.mnemonic !in setOf("JMP", "JSR") &&
                instruction.mnemonic !in storeMnemonics && instruction.mnemonic !in rmwMnemonics) {
                val mapped = mapAddress(base, state.mapper) ?: return
                val indexed = instruction.mode in setOf("abx", "aby", "indx", "indy")
                dataReferences.add(DataReference(
                    instruction.bank, instruction.address, mapped.bank, mapped.offset,
                    base, if (indexed) "INDEXED ROM DATA / POSSIBLE TABLE" else "ROM DATA REFERENCE"
                ))
            }
        }

        fun pushFlow(functionId: String, from: Location, destination: Location?, kind: String) {
            flowEdges.add(FlowEdge(
                functionId, from.bank, from.address,
                destination?.bank, destination?.address, kind
            ))
        }

        fun scheduleAddress(
            functionId: String,
            from: Location,
            address: Int,
            mapperState: MapperState,
            facts: CpuFacts,
            kind: String,
            block: Boolean
        ): Boolean {
            val destination = mapAddress(address, mapperState)
            if (destination == null) {
                works[functionId]?.endReasons?.add(
                    kind + " target 0x" + hex(address, 4) + " is unresolved for mapper " + mapper +
                        " and the currently known bank registers."
                )
                pushFlow(functionId, from, null, kind + "_UNRESOLVED")
                return false
            }
            val work = works[functionId]
            if (block) work?.blocks?.set(destination.key, BlockStart(destination.bank, destination.address))
            pushFlow(functionId, from, destination, kind)
            enqueueTask(FunctionTask(functionId, ExecutionState(destination, mapperState, facts)))
            return true
        }


        /**
         * Recover indirect dispatch targets from indexed ROM reads preceding JMP/RTS.
         * Tries interleaved words, split low/high arrays and small relative byte tables.
         * Only candidates with a plausible official-opcode prologue are scheduled.
         */
        fun recoverJumpTableTargets(
            functionId: String,
            from: Location,
            mapperState: MapperState,
            facts: CpuFacts
        ): Int {
            val work = works[functionId] ?: return 0
            val refs = dataReferences.mapNotNull { reference ->
                val source = work.instructions.values.firstOrNull {
                    it.bank == reference.sourceBank && it.address == reference.sourceAddress
                } ?: return@mapNotNull null
                if (!reference.kind.contains("INDEXED")) return@mapNotNull null
                if (source.bank != from.bank || from.offset - source.offset !in 0..0x800) {
                    return@mapNotNull null
                }
                if (source.mode !in setOf("abx", "aby")) return@mapNotNull null
                if (source.mnemonic !in setOf("LDA", "LDX", "LDY", "CMP")) return@mapNotNull null
                Triple(reference, source, if (source.mode == "abx") "X" else "Y")
            }.distinctBy {
                it.first.targetBank.toString() + ":" + it.first.targetOffset + ":" + it.third
            }.take(80)

            fun validateCodeStart(location: Location): Int {
                var offset = location.offset
                var valid = 0
                var usefulFlow = false
                val bankStart = location.bank * BANK_16K
                val bankLength = minOf(BANK_16K, prgBytes.size - bankStart)
                for (instructionIndex in 0 until 6) {
                    val absolute = bankStart + offset
                    val opcode = prgBytes.getOrNull(absolute)?.toInt()?.and(0xFF) ?: break
                    if (!allowUnofficialOpcodes && !ConsoleRomAnalyzer.isOfficial6502Opcode(opcode)) break
                    val mnemonic = ConsoleRomAnalyzer.opcodeName(opcode)
                    if (mnemonic in setOf("BRK", "RTI", "KIL", "???")) break
                    val mode = ConsoleRomAnalyzer.opcodeMode(opcode)
                    val length = ConsoleRomAnalyzer.instructionLength(mode)
                    if (offset < 0 || offset + length > bankLength) break
                    valid++
                    if (mnemonic in branchMnemonics || mnemonic in setOf("JMP", "JSR", "RTS")) usefulFlow = true
                    offset += length
                }
                return valid * 10 + if (usefulFlow) 8 else 0
            }

            fun resolveCodeTarget(raw: Int): Pair<Location, Int>? {
                val addresses = linkedSetOf<Int>()
                val value = raw and 0xFFFF
                if (value in 0x8000..0xFFFF) {
                    addresses.add(value)
                    addresses.add((value + 1) and 0xFFFF)
                } else if (value in 0x0000..0x3FFF) {
                    addresses.add(0x8000 or value)
                    addresses.add(0xC000 or value)
                    addresses.add(0x8000 or ((value + 1) and 0x3FFF))
                    addresses.add(0xC000 or ((value + 1) and 0x3FFF))
                }
                return addresses.asSequence().mapNotNull { address ->
                    val loc = mapAddress(address, mapperState) ?: return@mapNotNull null
                    val score = validateCodeStart(loc)
                    if (score >= 28) loc to score else null
                }.maxByOrNull { it.second }
            }

            data class Guess(
                val label: String,
                val register: String,
                val caseStride: Int,
                val entries: List<Pair<Int, Pair<Location, Int>>>,
                val score: Int
            )
            val guesses = mutableListOf<Guess>()

            fun addGuess(
                label: String,
                register: String,
                caseStride: Int,
                entries: List<Pair<Int, Pair<Location, Int>>>
            ) {
                val distinctCases = entries.distinctBy { it.first }
                val distinctTargets = distinctCases.map { it.second.first.key }.distinct()
                if (distinctCases.size >= 2 && distinctTargets.size >= 2) {
                    val score = distinctCases.sumOf { it.second.second } + distinctTargets.size * 12
                    guesses.add(Guess(label, register, caseStride, distinctCases, score))
                }
            }

            // Interleaved little-endian 16-bit pointers.
            refs.forEach { (reference, _, register) ->
                val bankStart = reference.targetBank * BANK_16K
                val bankLength = minOf(BANK_16K, prgBytes.size - bankStart)
                val entries = mutableListOf<Pair<Int, Pair<Location, Int>>>()
                var invalidRun = 0
                for (index in 0 until 96) {
                    val offset = reference.targetOffset + index * 2
                    if (offset < 0 || offset + 1 >= bankLength) break
                    val raw = (prgBytes[bankStart + offset].toInt() and 0xFF) or
                        ((prgBytes[bankStart + offset + 1].toInt() and 0xFF) shl 8)
                    val target = resolveCodeTarget(raw)
                    if (target == null) {
                        invalidRun++
                        if (invalidRun >= 3 && entries.size >= 2) break
                    } else {
                        entries.add(index to target)
                        invalidRun = 0
                    }
                }
                addGuess(
                    "interleaved word table bank${reference.targetBank}+0x${hex(reference.targetOffset, 4)}",
                    register,
                    2,
                    entries
                )
            }

            // Separate low/high byte arrays. The same X/Y register must index both arrays.
            val pairLimit = minOf(refs.size, 80)
            for (leftIndex in 0 until pairLimit) {
                for (rightIndex in leftIndex + 1 until pairLimit) {
                    val left = refs[leftIndex]
                    val right = refs[rightIndex]
                    if (left.third != right.third ||
                        left.first.targetBank != right.first.targetBank ||
                        left.first.targetOffset == right.first.targetOffset) continue
                    val bankStart = left.first.targetBank * BANK_16K
                    val bankLength = minOf(BANK_16K, prgBytes.size - bankStart)
                    val entries = mutableListOf<Pair<Int, Pair<Location, Int>>>()
                    var invalidRun = 0
                    for (index in 0 until 96) {
                        val lowOffset = left.first.targetOffset + index
                        val highOffset = right.first.targetOffset + index
                        if (lowOffset !in 0 until bankLength || highOffset !in 0 until bankLength) break
                        val raw = (prgBytes[bankStart + lowOffset].toInt() and 0xFF) or
                            ((prgBytes[bankStart + highOffset].toInt() and 0xFF) shl 8)
                        val target = resolveCodeTarget(raw)
                        if (target == null) {
                            invalidRun++
                            if (invalidRun >= 3 && entries.size >= 2) break
                        } else {
                            entries.add(index to target)
                            invalidRun = 0
                        }
                    }
                    addGuess(
                        "split low/high tables bank${left.first.targetBank}+0x${hex(left.first.targetOffset, 4)} / " +
                            "0x${hex(right.first.targetOffset, 4)}",
                        left.third,
                        1,
                        entries
                    )
                }
            }

            // Relative byte tables used by compact switch dispatchers.
            refs.forEach { (reference, source, register) ->
                val bankStart = reference.targetBank * BANK_16K
                val bankLength = minOf(BANK_16K, prgBytes.size - bankStart)
                val entries = mutableListOf<Pair<Int, Pair<Location, Int>>>()
                for (index in 0 until 48) {
                    val offset = reference.targetOffset + index
                    if (offset !in 0 until bankLength) break
                    val raw = prgBytes[bankStart + offset].toInt()
                    val signed = if (raw and 0x80 != 0) raw - 256 else raw
                    val addresses = listOf(
                        (source.address + signed) and 0xFFFF,
                        ((source.address and 0xFF00) or ((source.address + signed) and 0xFF)) and 0xFFFF,
                        (0x8000 + reference.targetOffset + signed) and 0xFFFF,
                        (0xC000 + reference.targetOffset + signed) and 0xFFFF
                    )
                    val target = addresses.asSequence().mapNotNull { address ->
                        val loc = mapAddress(address, mapperState) ?: return@mapNotNull null
                        val score = validateCodeStart(loc)
                        if (score >= 38) loc to score else null
                    }.maxByOrNull { it.second }
                    if (target != null) entries.add(index to target)
                }
                addGuess(
                    "relative-byte table bank${reference.targetBank}+0x${hex(reference.targetOffset, 4)}",
                    register,
                    1,
                    entries
                )
            }

            val best = guesses.maxByOrNull { it.score } ?: run {
                work.endReasons.add(
                    "Indirect dispatcher at 0x${hex(from.address, 4)}: tested ${refs.size} indexed PRG reference(s); " +
                        "no table produced two distinct targets with plausible official-opcode prologues."
                )
                return 0
            }

            var recovered = 0
            best.entries.forEach { (caseIndex, targetAndScore) ->
                val target = targetAndScore.first
                val kind = "JUMP_TABLE_${best.register}_CASE_${caseIndex * best.caseStride}"
                if (scheduleAddress(functionId, from, target.address, mapperState, facts, kind, true)) {
                    recovered++
                }
            }
            if (recovered > 0) {
                work.endReasons.add(
                    "Recovered $recovered indirect-dispatch target(s) from ${best.label}; table order remains heuristic."
                )
                warnings.add(
                    "Jump-table recovery at 0x${hex(from.address, 4)} expanded $recovered candidate case(s) from ${best.label}."
                )
            }
            return recovered
        }

// NES vectors are read from the final six PRG bytes, but analyzed only if
        // their backing bytes are part of the scanned prefix.
        if (vectorBytes.size >= 6 && !truncated) {
            val vectors = listOf(
                "NMI" to u16(vectorBytes, 0),
                "RESET" to u16(vectorBytes, 2),
                "IRQ/BRK" to u16(vectorBytes, 4)
            )
            for ((name, address) in vectors) {
                val location = if (address in 0x8000..0xFFFE) mapAddress(address, initialMapper) else null
                entries.add(EntryPoint(name, address, listOfNotNull(location)))
                if (location == null) {
                    warnings.add(name + " vector 0x" + hex(address, 4) + " could not be mapped to the scanned PRG.")
                } else {
                    addTask(location, initialMapper, CpuFacts(), "vector " + name)
                }
            }
        } else {
            warnings.add("Interrupt vectors were not traversed because the PRG image was truncated or the six-byte vector table was unavailable.")
        }

        var processedStates = 0
        while (tasks.isNotEmpty() && !globalLimitReached) {
            val task = tasks.removeFirst()
            queuedTasks.remove(task)
            processedStates++
            if ((processedStates and 255) == 0) {
                if (Thread.currentThread().isInterrupted) {
                    throw InterruptedException("NES analysis cancelled; completed output files and the last checkpoint were preserved.")
                }
                onProgress?.invoke("Tracing NES vectors and control flow", totalInstructions, MAX_TOTAL_INSTRUCTIONS)
            }
            val work = works[task.functionId] ?: continue
            val state = task.state
            // Ignore an older queued variant when a later incoming path widened it.
            if (work.incomingStates[abstractStateKey(state)] != state) continue
            if (!work.visited.add(state)) continue
            if (work.visited.size > MAX_STATES_PER_FUNCTION) {
                work.endReasons.add(
                    "Per-function abstract-state limit reached after state joining; " +
                        "remaining variants were omitted at ${work.visited.size} states."
                )
                continue
            }
            if (totalInstructions >= MAX_TOTAL_INSTRUCTIONS) {
                globalLimitReached = true
                break
            }
            val location = state.location
            val fileOffset = location.fileOffset
            if (fileOffset !in prgBytes.indices) {
                work.endReasons.add("Execution reached a physical PRG offset outside the scanned image.")
                continue
            }

            val opcode = prgBytes[fileOffset].toInt() and 0xFF
            val mnemonic = ConsoleRomAnalyzer.opcodeName(opcode)
            val mode = ConsoleRomAnalyzer.opcodeMode(opcode)
            val length = ConsoleRomAnalyzer.instructionLength(mode)
            if (location.offset + length > minOf(BANK_16K, prgBytes.size - location.bank * BANK_16K)) {
                work.endReasons.add("Instruction bytes cross the end of a physical 16 KiB PRG bank.")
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
            if (!allowUnofficialOpcodes && !ConsoleRomAnalyzer.isOfficial6502Opcode(opcode)) {
                val warning = "Suspicious unofficial 6502 opcode 0x" + hex(opcode, 2) +
                    " (" + mnemonic + ") at bank" + location.bank + "+0x" + hex(location.offset, 4) +
                    " / CPU 0x" + hex(location.address, 4) +
                    "; decoding stopped here to avoid treating data as executable code."
                work.endReasons.add(warning)
                warnings.add(warning)
                flowEdges.add(FlowEdge(task.functionId, location.bank, location.address,
                    null, null, "SUSPICIOUS_UNOFFICIAL_OPCODE"))
                continue
            }
            work.instructions[instruction.key] = instruction
            // Count physical instructions once, not repeated executions under different states.
            if (decodedInstructionKeys.add(instruction.bank * BANK_16K + instruction.offset)) totalInstructions++
            addDataAndHardwareReference(instruction, state)

            val writeAddress = if (mnemonic in storeMnemonics || mnemonic in rmwMnemonics) {
                effectiveAddress(instruction, state)
            } else null
            val writeValue = if (mnemonic in storeMnemonics) storedValue(instruction, state.cpu) else null
            var nextCpu = updateCpuFacts(instruction, state)
            var nextMapper = state.mapper
            if (writeAddress != null && writeAddress in 0x8000..0xFFFF) {
                nextMapper = applyMapperWrite(state.mapper, writeAddress, writeValue)
                if (nextMapper != state.mapper) {
                    val (selected, description) = mapperDescription(nextMapper)
                    bankSwitches.add(BankSwitchEvent(
                        location.bank, location.address, writeAddress, selected, writeValue, mapper, description
                    ))
                }
            } else if (writeAddress == null &&
                mnemonic in storeMnemonics &&
                mode in setOf("abx", "aby") &&
                (operandBase(instruction) ?: 0) >= 0x8000 &&
                mapper in setOf(1, 2, 4, 7)
            ) {
                // The effective register address is still within the mapper's
                // register window, but X/Y is unknown; do not retain a stale bank.
                nextMapper = when (mapper) {
                    2 -> state.mapper.copy(uxromBank = null)
                    7 -> state.mapper.copy(axromBank = null)
                    1 -> state.mapper.copy(mmc1Shift = null)
                    4 -> state.mapper
                    else -> state.mapper
                }
                warnings.add("Mapper write at 0x" + hex(location.address, 4) + " has an unknown indexed address/value; following PRG bank state is conservative.")
            }

            fun enqueueFallthrough(kind: String = "FALLTHROUGH", block: Boolean = false) {
                scheduleAddress(task.functionId, location, fallthrough, nextMapper, nextCpu, kind, block)
            }

            when {
                mnemonic == "RTS" -> {
                    val pushed = nextCpu.pushedBytes
                    val low = pushed.lastOrNull()
                    val high = pushed.getOrNull(pushed.size - 2)
                    val computedTarget = if (low != null && high != null) {
                        ((high shl 8) or low) + 1
                    } else null
                    val callerReturn = callSites[task.functionId]
                        ?.firstOrNull { it.returnAddress == computedTarget }
                    if (callerReturn != null) {
                        work.endReasons.add("RTS returned through a modeled JSR stack frame.")
                        addReturnEffect(
                            task.functionId,
                            nextMapper,
                            nextCpu.copy(pushedBytes = pushed.dropLast(2))
                        )
                    } else {
                        val computedLocation = computedTarget?.takeIf { it in 0x8000..0xFFFF }?.let {
                            mapAddress(it, nextMapper)
                        }
                        if (computedLocation != null) {
                            work.blocks[computedLocation.key] = BlockStart(computedLocation.bank, computedLocation.address)
                            flowEdges.add(FlowEdge(task.functionId, location.bank, location.address,
                                computedLocation.bank, computedLocation.address, "RTS_COMPUTED_JUMP"))
                            enqueueTask(FunctionTask(task.functionId,
                                ExecutionState(computedLocation, nextMapper,
                                    nextCpu.copy(pushedBytes = pushed.dropLast(2)))))
                            work.endReasons.add("RTS computed jump recovered from two known stack bytes (common RTS trampoline pattern).")
                        } else {
                            val recovered = recoverJumpTableTargets(task.functionId, location, nextMapper, nextCpu)
                            if (recovered == 0) work.endReasons.add("RTS return")
                            else work.endReasons.add("RTS also exposed a heuristic table-dispatch path.")
                            addReturnEffect(task.functionId, nextMapper, nextCpu)
                        }
                    }
                }
                mnemonic == "RTI" -> work.endReasons.add("RTI interrupt return")
                mnemonic == "BRK" -> work.endReasons.add("BRK interrupt")
                mnemonic == "KIL" -> work.endReasons.add("KIL / CPU halt")
                mnemonic == "JMP" && mode == "ind" -> {
                    val pointer = target ?: 0
                    val highAddress = if ((pointer and 0x00FF) == 0x00FF) pointer and 0xFF00 else (pointer + 1) and 0xFFFF
                    val lowValue = readMemory(pointer, state)
                    val highValue = readMemory(highAddress, state)
                    val computed = if (lowValue != null && highValue != null) lowValue or (highValue shl 8) else null
                    if (computed != null) {
                        scheduleAddress(task.functionId, location, computed, nextMapper, nextCpu, "INDIRECT_JUMP", true)
                    } else {
                        if (pointer in 0x8000..0xFFFF) {
                            mapAddress(pointer, state.mapper)?.let { mapped ->
                                dataReferences.add(DataReference(
                                    location.bank, location.address, mapped.bank, mapped.offset,
                                    pointer, "INDIRECT JMP POINTER / POSSIBLE JUMP TABLE"
                                ))
                            }
                        }
                        val recovered = recoverJumpTableTargets(task.functionId, location, nextMapper, nextCpu)
                        if (recovered == 0) {
                            work.endReasons.add(
                                "Indirect JMP pointer 0x" + hex(pointer, 4) +
                                    " could not be resolved; no strong indexed jump-table candidate was found."
                            )
                        }
                    }
                }
                mnemonic == "JMP" -> {
                    val destination = target
                    if (destination != null) {
                        scheduleAddress(task.functionId, location, destination, nextMapper, nextCpu, "JUMP", true)
                    } else {
                        work.endReasons.add("JMP had no absolute target.")
                    }
                }
                mnemonic == "JSR" -> {
                    val destinationAddress = target
                    val destination = destinationAddress?.let { mapAddress(it, nextMapper) }
                    if (destination == null) {
                        work.endReasons.add("JSR target 0x" + hex(destinationAddress ?: 0, 4) +
                            " could not be mapped using the active PRG bank registers.")
                    } else {
                        // 6502 JSR pushes the address of its last operand byte (high then low).
                        // RTS increments the popped address, yielding the fall-through PC.
                        val pushedReturnAddress = (fallthrough - 1) and 0xFFFF
                        val returnStack = (nextCpu.pushedBytes +
                            ((pushedReturnAddress ushr 8) and 0xFF) +
                            (pushedReturnAddress and 0xFF)).takeLast(16)
                        val calleeCpu = nextCpu.copy(pushedBytes = returnStack)
                        val calleeId = addTask(destination, nextMapper, calleeCpu, "JSR from " + task.functionId +
                            " at 0x" + hex(location.address, 4))
                        if (calleeId == null) {
                            work.endReasons.add("Function limit reached; JSR target 0x" + hex(destinationAddress!!, 4) + " was not expanded.")
                        } else {
                            val mapping = when (mapper) {
                                2 -> if (destinationAddress!! < 0xC000) "UxROM active bank " + (nextMapper.uxromBank ?: "unknown") else "UxROM fixed upper bank"
                                1 -> "MMC1 mode " + ((nextMapper.mmc1Control ushr 2) and 3) + ", PRG register " + nextMapper.mmc1PrgBank
                                4 -> "MMC3 PRG mode " + nextMapper.mmc3PrgMode + ", R6/R7 tracked"
                                7 -> "AxROM bank " + (nextMapper.axromBank ?: "unknown")
                                else -> "static PRG mapping"
                            }
                            callEdges.add(CallEdge(task.functionId, location.bank, location.address,
                                calleeId, destinationAddress!!, destination.bank, mapping))
                            val site = CallSite(task.functionId, location.bank, location.address, calleeId, fallthrough)
                            val sites = callSites.getOrPut(calleeId) { mutableListOf() }
                            if (site !in sites) sites.add(site)
                            returnEffects[calleeId]?.forEach { effect -> propagateReturn(site, effect) }
                        }
                    }
                }
                mnemonic in branchMnemonics -> {
                    val branchTarget = target
                    if (branchTarget != null) {
                        scheduleAddress(task.functionId, location, branchTarget, nextMapper, nextCpu, "BRANCH_TAKEN", true)
                    }
                    enqueueFallthrough("BRANCH_NOT_TAKEN", true)
                    if (branchTarget != null) {
                        val targetLoc = mapAddress(branchTarget, nextMapper)
                        pushFlow(task.functionId, location, targetLoc, "BRANCH_TAKEN")
                    }
                    val fallLoc = mapAddress(fallthrough, nextMapper)
                    pushFlow(task.functionId, location, fallLoc, "BRANCH_NOT_TAKEN")
                }
                else -> enqueueFallthrough()
            }
        }

        if (globalLimitReached) warnings.add("Global instruction limit reached; the remaining paths were not expanded.")
        if (tasks.isNotEmpty()) warnings.add("Some queued execution states were omitted by analysis limits.")
        if (entries.none { it.candidates.isNotEmpty() } && !truncated) {
            warnings.add("No valid NMI/RESET/IRQ entry point was mapped. Raw PRG bytes remain available for inspection.")
        }
        if (mapper in setOf(1, 2, 4, 7) && bankSwitches.isEmpty()) {
            warnings.add("No statically resolved PRG bank-register write was observed. Indexed or indirect mapper writes may still be present.")
        }

        val functions = works.values.map { work ->
            FunctionAnalysis(
                work.id, work.bank, work.startAddress, work.roots.toList(),
                work.instructions.values.sortedWith(compareBy<Instruction>({ it.bank }, { it.offset }, { it.address })),
                work.blocks.values.sortedWith(compareBy<BlockStart>({ it.bank }, { it.address })),
                work.endReasons.toList()
            )
        }.sortedWith(compareBy<FunctionAnalysis>({ it.bank }, { it.startAddress }))

        return Result(
            mapper, prgBytes.size, bankCount, entries, functions,
            callEdges.toList(), flowEdges.toList(), dataReferences.toList(),
            hardwareAccesses.toList(), bankSwitches.toList(), warnings.toList(), truncated
        )
    }

    fun uniqueInstructionCount(result: Result): Int =
        result.functions.asSequence()
            .flatMap { it.instructions.asSequence() }
            .distinctBy { it.bank * BANK_16K + it.offset }
            .count()

    fun writeReports(
        result: Result,
        outputDirectory: File,
        prgBytes: ByteArray,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol> = emptyMap()
    ) {
        if (!outputDirectory.exists() && !outputDirectory.mkdirs()) {
            error("Could not create NES analysis report folder.")
        }

        File(outputDirectory, "nes-function-report.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · NES FUNCTION ANALYSIS")
            out.appendLine("Mapper: " + result.mapper)
            out.appendLine("PRG banks scanned: " + result.bankCount)
            out.appendLine("PRG bytes scanned: " + result.scannedBytes)
            out.appendLine("Detected functions: " + result.functions.size)
            out.appendLine("Unique reachable instructions: " + uniqueInstructionCount(result))
            out.appendLine("Function-local instruction references: " + result.functions.sumOf { it.instructions.size })
            out.appendLine("Call edges: " + result.callEdges.size)
            out.appendLine("Control-flow edges: " + result.flowEdges.size)
            out.appendLine("Recovered jump-table candidate edges: " + result.flowEdges.count { it.kind.startsWith("JUMP_TABLE_") })
            out.appendLine("Suspicious unofficial opcode stops: " + result.warnings.count { it.startsWith("Suspicious unofficial 6502 opcode") })
            out.appendLine("Unofficial opcodes accepted: " + (if (result.warnings.any { it.contains("Unofficial opcode mode enabled") }) "yes" else "no; strict official-only mode"))
            out.appendLine("Resolved PRG bank writes: " + result.bankSwitches.size)
            out.appendLine("ROM data references: " + result.dataReferences.size)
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
                val name = functionName(function, result)
                out.append(function.id).append("  ").append(name)
                    .append("  bank=").append(function.bank.toString())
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
        }

        File(outputDirectory, "nes-control-flow.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · NES CONTROL FLOW / BASIC BLOCKS")
            result.functions.forEach { function ->
                out.appendLine()
                out.appendLine("FUNCTION " + function.id + " (" + functionName(function, result) + ")")
                function.blocks.forEach { block ->
                    out.appendLine("  BLOCK bank" + block.bank + " 0x" + hex(block.address, 4))
                }
                result.flowEdges.filter { it.functionId == function.id }.forEach { edge ->
                    val to = if (edge.toBank == null || edge.toAddress == null) "unresolved"
                    else "bank" + edge.toBank + ":0x" + hex(edge.toAddress, 4)
                    out.appendLine("  " + edge.kind + " bank" + edge.fromBank + ":0x" +
                        hex(edge.fromAddress, 4) + " -> " + to)
                }
            }
        }

        File(outputDirectory, "nes-call-graph.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · NES CALL GRAPH")
            out.appendLine("DOT-compatible graph:")
            out.appendLine("digraph NES_CallGraph {")
            result.functions.forEach {
                out.appendLine("  \"" + it.id + "\" [label=\"" + functionName(it, result) + "\\n" + it.id + "\"];")
            }
            result.callEdges.forEach { edge ->
                out.appendLine("  \"" + edge.callerId + "\" -> \"" + edge.calleeId +
                    "\" [label=\"0x" + hex(edge.targetAddress, 4) + " bank " + edge.targetBank + "\"];")
            }
            out.appendLine("}")
            out.appendLine()
            result.callEdges.forEach { edge ->
                out.appendLine(edge.callerId + " -> " + edge.calleeId + " at 0x" +
                    hex(edge.targetAddress, 4) + " (bank " + edge.targetBank + "; " + edge.mapping + ")")
            }
        }

        File(outputDirectory, "nes-bank-switches.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("DecompileKIX · PRG BANK SWITCH TRACE")
            result.bankSwitches.forEach { event ->
                out.appendLine("bank" + event.bank + " 0x" + hex(event.instructionAddress, 4) +
                    " writes 0x" + hex(event.registerAddress, 4) + " value=" +
                    (event.value?.let { "0x" + hex(it, 2) } ?: "unknown") +
                    " -> " + event.description)
            }
            if (result.bankSwitches.isEmpty()) out.appendLine("No resolved bank write found.")
        }

        File(outputDirectory, "nes-data-map.txt").bufferedWriter(Charsets.UTF_8).use { out ->
            val codeBytes = HashSet<Int>()
            val codeAddressesByBank = LinkedHashMap<Int, MutableSet<Int>>()
            result.functions.forEach { function ->
                val addresses = codeAddressesByBank.getOrPut(function.bank) { LinkedHashSet() }
                function.instructions.forEach { instruction ->
                    addresses.add(instruction.address)
                    instruction.bytes.indices.forEach { index ->
                        codeBytes.add(function.bank * BANK_16K + instruction.offset + index)
                    }
                }
            }

            val dataBytes = LinkedHashMap<Int, DataReference>()
            result.dataReferences.forEach { reference ->
                val length = if (reference.kind.contains("INDEXED")) 0x100 else 2
                for (i in 0 until length) {
                    val key = reference.targetBank * BANK_16K + reference.targetOffset + i
                    if (key !in codeBytes && dataBytes.size < 100000) dataBytes.putIfAbsent(key, reference)
                }
            }

            val asciiCandidates = mutableListOf<String>()
            val asciiCandidateByteKeys = HashSet<Int>()
            var bank = 0
            while (bank < result.bankCount && asciiCandidates.size < 500) {
                val bankStart = bank * BANK_16K
                val bankEnd = minOf(prgBytes.size, bankStart + BANK_16K)
                var offset = 0
                while (offset < bankEnd - bankStart && asciiCandidates.size < 500) {
                    val value = prgBytes[bankStart + offset].toInt() and 0xFF
                    if (value in 0x20..0x7E) {
                        val start = offset
                        val bytes = StringBuilder()
                        while (offset < bankEnd - bankStart) {
                            val next = prgBytes[bankStart + offset].toInt() and 0xFF
                            if (next !in 0x20..0x7E) break
                            if (bank * BANK_16K + offset in codeBytes) break
                            bytes.append(next.toChar())
                            offset++
                        }
                        if (bytes.length >= 4) {
                            for (candidateOffset in start until offset) {
                                asciiCandidateByteKeys.add(bankStart + candidateOffset)
                            }
                            val cpuBase = if (result.bankCount == 1 || bank == result.bankCount - 1) 0xC000 else 0x8000
                            asciiCandidates.add(
                                "bank" + bank + "+0x" + hex(start, 4) +
                                    " CPU~0x" + hex(cpuBase + start, 4) + " \"" +
                                    bytes.toString().replace("\\", "\\\\").replace("\"", "\\\"") + "\""
                            )
                        } else if (offset == start) {
                            offset++
                        }
                    } else {
                        offset++
                    }
                }
                bank++
            }

            val pointerTableCandidates = mutableListOf<String>()
            val pointerTableByteKeys = HashSet<Int>()
            result.dataReferences.filter { it.kind.contains("INDEXED") }
                .distinctBy { it.targetBank.toString() + ":" + it.targetOffset }
                .forEach { reference ->
                    if (pointerTableCandidates.size >= 500) return@forEach
                    val start = reference.targetOffset.coerceAtLeast(0)
                    val end = minOf(
                        prgBytes.size - reference.targetBank * BANK_16K,
                        start + 0x80,
                        BANK_16K
                    )
                    if (end - start < 6) return@forEach
                    val words = mutableListOf<String>()
                    var valid = 0
                    var local = start
                    while (local + 1 < end) {
                        val absolute = reference.targetBank * BANK_16K + local
                        val word = (prgBytes[absolute].toInt() and 0xFF) or
                            ((prgBytes[absolute + 1].toInt() and 0xFF) shl 8)
                        if (word in 0x8000..0xFFFF) {
                            val knownTarget = codeAddressesByBank[reference.targetBank]?.contains(word) == true
                            if (knownTarget) valid++
                            words.add("0x" + hex(word, 4) + if (knownTarget) "*" else "")
                        } else {
                            words.add("----")
                        }
                        local += 2
                    }
                    if (valid >= 2) {
                        for (tableOffset in start until minOf(local, end)) {
                            pointerTableByteKeys.add(reference.targetBank * BANK_16K + tableOffset)
                        }
                        pointerTableCandidates.add(
                            "bank" + reference.targetBank + "+0x" + hex(start, 4) +
                                " referenced at bank" + reference.sourceBank + " 0x" +
                                hex(reference.sourceAddress, 4) + ": " + words.take(24).joinToString(", ")
                        )
                    }
                }

            val classifiedByteKeys = LinkedHashSet<Int>().apply {
                addAll(codeBytes)
                addAll(dataBytes.keys)
                addAll(asciiCandidateByteKeys)
                addAll(pointerTableByteKeys)
            }
            val classifiedUniqueBytes = classifiedByteKeys.count { it in 0 until result.scannedBytes }
            val unknownBytes = (result.scannedBytes - classifiedUniqueBytes).coerceAtLeast(0)
            val coveragePercent = if (result.scannedBytes == 0) 0.0
                else classifiedUniqueBytes * 100.0 / result.scannedBytes
            val uniqueInstructions = uniqueInstructionCount(result)
            val jumpTableEdgeCount = result.flowEdges.count { it.kind.startsWith("JUMP_TABLE_") }

            out.appendLine("DecompileKIX · NES CODE / DATA CLASSIFICATION")
            out.appendLine("Unique reachable instructions: " + uniqueInstructions)
            out.appendLine("Reachable instruction bytes: " + codeBytes.size)
            out.appendLine("Referenced, non-code candidate bytes: " + dataBytes.size)
            out.appendLine("ASCII text candidates (capped at 500): " + asciiCandidates.size)
            out.appendLine("ASCII candidate bytes: " + asciiCandidateByteKeys.size)
            out.appendLine("Possible indexed pointer tables (capped at 500): " + pointerTableCandidates.size)
            out.appendLine("Possible pointer-table bytes: " + pointerTableByteKeys.size)
            out.appendLine("Recovered indirect jump-table target edges: " + jumpTableEdgeCount)
            out.appendLine("Classified bytes (unique union; heuristic categories): " + classifiedUniqueBytes)
            out.appendLine("Unreached / unclassified bytes: " + unknownBytes)
            out.appendLine("Approximate classified coverage: " + String.format(Locale.ROOT, "%.2f%%", coveragePercent))
            out.appendLine("Coverage is a union of code/data/text/table candidates; candidates may be false positives.")
            out.appendLine()
            out.appendLine("ROM DATA REFERENCES")
            result.dataReferences.distinctBy {
                it.sourceBank.toString() + ":" + it.sourceAddress + ":" + it.targetBank + ":" + it.targetOffset
            }.forEach { ref ->
                out.appendLine(
                    "bank" + ref.sourceBank + " 0x" + hex(ref.sourceAddress, 4) +
                        " -> bank" + ref.targetBank + "+0x" + hex(ref.targetOffset, 4) +
                        " (CPU 0x" + hex(ref.targetAddress, 4) + "): " + ref.kind
                )
            }
            out.appendLine()
            out.appendLine("POSSIBLE 16-BIT CODE POINTER TABLES")
            if (pointerTableCandidates.isEmpty()) out.appendLine("No high-confidence candidate found from indexed ROM reads.")
            pointerTableCandidates.forEach { out.appendLine(it) }
            out.appendLine()
            out.appendLine("ASCII / TEXT CANDIDATES (heuristic; may include coincidental printable bytes)")
            asciiCandidates.forEach { out.appendLine(it) }
            out.appendLine()
            out.appendLine("REFERENCED DATA CANDIDATES")
            dataBytes.entries.take(12000).forEach { (absolute, ref) ->
                val targetBank = absolute / BANK_16K
                val targetOffset = absolute % BANK_16K
                out.appendLine(
                    "bank" + targetBank + "+0x" + hex(targetOffset, 4) +
                        " referenced by bank" + ref.sourceBank + " 0x" + hex(ref.sourceAddress, 4)
                )
            }
            out.appendLine()
            out.appendLine("CLASSIFICATION RULES")
            out.appendLine("REACHABLE_CODE: reached from reset/NMI/IRQ or a resolved call/jump/branch path.")
            out.appendLine("REFERENCED_DATA: a ROM address is read as data; indexed reads receive a 256-byte candidate window.")
            out.appendLine("POSSIBLE_POINTER_TABLE: indexed-read bytes contain multiple little-endian values matching known code addresses; candidate only, not proof.")
            out.appendLine("ASCII_TEXT_CANDIDATE: at least four printable bytes outside known reachable instruction bytes.")
            out.appendLine("UNREACHED_UNKNOWN: no proof of code or data. It may be a jump table, graphics-like bytes, code behind an indirect jump, or unused content.")
            out.appendLine("CHR-ROM remains available as chr-rom.bin and is additionally decoded into palette-neutral 2bpp PNG tile atlases.")
        }

        writeSymbolHeader(result, outputDirectory, ramSymbols)
        annotateAssemblyListing(File(outputDirectory, "nes-prg-disassembly.asm"), result)
        val parts = File(outputDirectory, "nes-asm-parts")
        if (parts.isDirectory) {
            parts.listFiles()?.filter { it.isFile && it.extension.equals("asm", true) }?.forEach {
                annotateAssemblyListing(it, result, preserveRawCopy = false)
            }
        }

        val suspiciousEdges = result.flowEdges.filter { it.kind == "SUSPICIOUS_UNOFFICIAL_OPCODE" }
        File(outputDirectory, "nes-suspicious-code.txt").writeText(buildString {
            appendLine("DecompileKIX · NES SUSPICIOUS CODE / DATA BOUNDARIES")
            appendLine("Default policy: official NMOS 6502 opcodes only (NES 2A03 has decimal arithmetic disabled).")
            appendLine("Unofficial opcode bytes stop a path; they are not added to the reachable instruction set.")
            appendLine("Suspicious opcode boundaries: " + suspiciousEdges.size)
            appendLine()
            suspiciousEdges.forEach { edge ->
                val owner = result.functions.firstOrNull { it.id == edge.functionId }
                appendLine("function=" + edge.functionId +
                    " bank=" + edge.fromBank +
                    " cpu=0x" + hex(edge.fromAddress, 4) +
                    " classification=UNOFFICIAL_OPCODE_OR_DATA")
                owner?.endReasons?.filter { "0x" + hex(edge.fromAddress, 4) in it }?.forEach {
                    appendLine("  " + it)
                }
            }
            appendLine()
            appendLine("Important: some commercial NES software intentionally uses unofficial opcodes.")
            appendLine("For such ROMs, a future explicit opt-in mode may allow those paths; it must not be the default.")
        }, Charsets.UTF_8)

        File(outputDirectory, "nes-control-flow.json").bufferedWriter(Charsets.UTF_8).use { out ->
            out.appendLine("{")
            out.appendLine("  \"mapper\": " + result.mapper + ",")
            out.appendLine("  \"scannedBytes\": " + result.scannedBytes + ",")
            out.appendLine("  \"bankCount\": " + result.bankCount + ",")
            out.appendLine("  \"functionCount\": " + result.functions.size + ",")
            out.appendLine("  \"callCount\": " + result.callEdges.size + ",")
            out.appendLine("  \"uniqueInstructionCount\": " + uniqueInstructionCount(result) + ",")
            out.appendLine("  \"jumpTableCandidateCount\": " + result.flowEdges.count { it.kind.startsWith("JUMP_TABLE_") } + ",")
            out.appendLine("  \"suspiciousUnofficialOpcodeCount\": " + result.flowEdges.count { it.kind == "SUSPICIOUS_UNOFFICIAL_OPCODE" } + ",")
            out.appendLine("  \"unofficialOpcodesAllowed\": false,")
            out.append("  \"entries\": [")
            result.entries.forEachIndexed { index, entry ->
                if (index > 0) out.append(",")
                out.append("{\"name\":\"").append(jsonEscape(entry.name))
                    .append("\",\"address\":").append(entry.address.toString())
                    .append(",\"candidates\":[")
                entry.candidates.forEachIndexed { candidateIndex, loc ->
                    if (candidateIndex > 0) out.append(",")
                    out.append("{\"bank\":").append(loc.bank.toString())
                        .append(",\"address\":").append(loc.address.toString()).append("}")
                }
                out.append("]}")
            }
            out.appendLine("],")
            out.append("  \"functions\": [")
            result.functions.forEachIndexed { index, function ->
                if (index > 0) out.append(",")
                out.append("{\"id\":\"").append(jsonEscape(function.id))
                    .append("\",\"name\":\"").append(jsonEscape(functionName(function, result)))
                    .append("\",\"bank\":").append(function.bank.toString())
                    .append(",\"startAddress\":").append(function.startAddress.toString())
                    .append(",\"instructionCount\":").append(function.instructions.size.toString())
                    .append(",\"blockCount\":").append(function.blocks.size.toString()).append("}")
            }
            out.appendLine("],")
            out.append("  \"calls\": [")
            result.callEdges.forEachIndexed { index, edge ->
                if (index > 0) out.append(",")
                out.append("{\"caller\":\"").append(jsonEscape(edge.callerId))
                    .append("\",\"callee\":\"").append(jsonEscape(edge.calleeId))
                    .append("\",\"targetAddress\":").append(edge.targetAddress.toString())
                    .append(",\"targetBank\":").append(edge.targetBank.toString()).append("}")
            }
            out.appendLine("],")
            out.append("  \"bankSwitches\": [")
            result.bankSwitches.forEachIndexed { index, event ->
                if (index > 0) out.append(",")
                out.append("{\"instructionAddress\":").append(event.instructionAddress.toString())
                    .append(",\"registerAddress\":").append(event.registerAddress.toString())
                    .append(",\"value\":").append((event.value ?: -1).toString())
                    .append(",\"selectedBank\":").append((event.selectedBank ?: -1).toString()).append("}")
            }
            out.appendLine("],")
            out.append("  \"warnings\": [")
            result.warnings.forEachIndexed { index, warning ->
                if (index > 0) out.append(",")
                out.append("\"").append(jsonEscape(warning)).append("\"")
            }
            out.appendLine("]")
            out.appendLine("}")
        }
    }

    private fun writeSymbolHeader(
        result: Result,
        outputDirectory: File,
        ramSymbols: Map<Int, NesRamSymbolDatabase.Symbol>
    ) {
        val ramAddresses = LinkedHashSet<Int>()
        result.functions.forEach { function ->
            function.instructions.forEach { instruction ->
                val lo = instruction.bytes.getOrNull(1) ?: return@forEach
                val hi = instruction.bytes.getOrElse(2) { 0 }
                val base = when (instruction.mode) {
                    "zp", "zpx", "zpy", "indx", "indy" -> lo
                    "abs", "abx", "aby", "ind" -> lo or (hi shl 8)
                    else -> -1
                }
                if (base in 0x0000..0x07FF) ramAddresses.add(base and 0x07FF)
            }
        }
        ramSymbols.keys.forEach { ramAddresses.add(it and 0x07FF) }
        val names = hardwareNames()
        File(outputDirectory, "nes-hardware-symbols.h").writeText(buildString {
            appendLine("/* DecompileKIX · NES 2A03 / PPU / APU and game RAM symbols */")
            names.forEach { (address, name) ->
                appendLine("#define " + name + " ((uint16_t)0x" + hex(address, 4) + ")")
            }
            ramSymbols.toSortedMap().forEach { (address, symbol) ->
                appendLine("#define " + symbol.name + " ((uint16_t)0x" + hex(address, 4) + ")")
            }
            ramAddresses.sorted().filter { it !in ramSymbols.keys }.forEach { address ->
                appendLine("#define NES_RAM_" + hex(address, 4) + " ((uint16_t)0x" + hex(address, 4) + ")")
            }
        }, Charsets.UTF_8)

        File(outputDirectory, "nes-symbol-map.txt").writeText(buildString {
            appendLine("DecompileKIX · NES SYMBOL MAP")
            appendLine("Hardware register names are exact documented aliases.")
            appendLine("Unmapped RAM addresses retain neutral address-derived labels.")
            appendLine("Named RAM entries are analyst hints or project-local overrides; verify them against the current ROM.")
            appendLine()
            names.forEach { (address, name) ->
                appendLine("0x" + hex(address, 4) + "  " + name)
            }
            appendLine()
            appendLine("AUTO-INFERRED RAM CANDIDATES")
            ramSymbols.toSortedMap().filter { it.value.confidence.startsWith("AUTO_") }.forEach { (address, symbol) ->
                appendLine("0x" + hex(address, 4) + "  " + symbol.name + "  [" + symbol.confidence + "]  " + symbol.description)
            }
            appendLine()
            appendLine("ANALYST HINTS / PROJECT OVERRIDES (not automatic inference)")
            ramSymbols.toSortedMap().filter { !it.value.confidence.startsWith("AUTO_") }.forEach { (address, symbol) ->
                appendLine("0x" + hex(address, 4) + "  " + symbol.name + "  [" + symbol.confidence + "]  " + symbol.description)
            }
            ramAddresses.sorted().filter { it !in ramSymbols.keys }.forEach { address ->
                appendLine("0x" + hex(address, 4) + "  NES_RAM_" + hex(address, 4) + "  [NOT_INFERRED]")
            }
        }, Charsets.UTF_8)

        val ramUsage = LinkedHashMap<Int, MutableList<String>>()
        result.functions.forEach { function ->
            function.instructions.forEach { instruction ->
                val lo = instruction.bytes.getOrNull(1) ?: return@forEach
                val hi = instruction.bytes.getOrElse(2) { 0 }
                val base = when (instruction.mode) {
                    "zp", "zpx", "zpy", "indx", "indy" -> lo
                    "abs", "abx", "aby", "ind" -> lo or (hi shl 8)
                    else -> -1
                }
                if (base in 0x0000..0x07FF) {
                    val access = if (instruction.mnemonic in storeMnemonics || instruction.mnemonic in rmwMnemonics) "WRITE" else "READ"
                    ramUsage.getOrPut(base and 0x07FF) { mutableListOf() }.add(instruction.mnemonic + ":" + access)
                }
            }
        }
        File(outputDirectory, "nes-ram-inference.txt").writeText(buildString {
            appendLine("DecompileKIX · NES GAME RAM ACCESS / ROLE CANDIDATES")
            appendLine("Role names are statistical candidates; they are not recovered source variable names.")
            appendLine("AUTO_HIGH / AUTO_MEDIUM / AUTO_LOW are pattern confidence bands, not probabilities.")
            appendLine("ANALYST_HINT and PROJECT_OVERRIDE are never counted as automatic inference.")
            val addresses = (ramUsage.keys + ramSymbols.keys).toSortedSet()
            addresses.forEach { address ->
                val uses = ramUsage[address].orEmpty()
                val writes = uses.count { it.endsWith(":WRITE") }
                val reads = uses.count { it.endsWith(":READ") }
                val operations = uses.map { it.substringBefore(':') }.toSet()
                val symbol = ramSymbols[address]
                val role = when {
                    symbol != null -> symbol.name.substringAfter("NES_RAM_")
                    operations.any { it == "INC" || it == "DEC" } -> "COUNTER_CANDIDATE"
                    operations.any { it == "CMP" || it == "CPX" || it == "CPY" || it == "BIT" } -> "STATE_OR_FLAG_CANDIDATE"
                    writes > 0 && reads > 0 -> "MUTABLE_RAM_BYTE_CANDIDATE"
                    writes > 0 -> "WRITTEN_RAM_BYTE_CANDIDATE"
                    reads > 0 -> "READ_RAM_BYTE_CANDIDATE"
                    else -> "RAM_BYTE_CANDIDATE"
                }
                val confidence = symbol?.confidence ?: "NOT_INFERRED"
                val description = symbol?.description ?: "Insufficient repeated access-pattern evidence for a stronger role."
                appendLine("0x" + hex(address, 4) + "  " + (symbol?.name ?: "NES_RAM_" + hex(address, 4)) +
                    "  role=" + role + "  source=" + confidence +
                    "  reads=" + reads + "  writes=" + writes +
                    "  ops=" + operations.sorted().joinToString(",") +
                    "  evidence=" + description)
            }
        }, Charsets.UTF_8)
    }

    private fun annotateAssemblyListing(file: File, result: Result, preserveRawCopy: Boolean = true) {
        if (!file.isFile) return
        if (preserveRawCopy) {
            val raw = File(file.parentFile, file.nameWithoutExtension + ".raw.asm")
            if (!raw.exists()) file.copyTo(raw, overwrite = false)
        }

        val reachableStarts = HashSet<Int>()
        val reachableInstructionBytes = HashSet<Int>()
        result.functions.forEach { function ->
            function.instructions.forEach { instruction ->
                val absolute = instruction.bank * BANK_16K + instruction.offset
                reachableStarts.add(absolute)
                instruction.bytes.indices.forEach { reachableInstructionBytes.add(absolute + it) }
            }
        }

        val referencedDataBytes = HashSet<Int>()
        result.dataReferences.forEach { reference ->
            val length = if (reference.kind.contains("INDEXED")) 0x100 else 2
            for (index in 0 until length) {
                if (referencedDataBytes.size >= 100000) break
                referencedDataBytes.add(reference.targetBank * BANK_16K + reference.targetOffset + index)
            }
        }

        val rowPattern = Regex("^(bank\\d+)\\+([0-9A-Fa-f]{4})\\s{2,}([0-9A-Fa-f ]+?)\\s{2,}([A-Za-z.]+)(.*)$")
        val statusSuffix = Regex("\\s+; \\[(REACHABLE_CODE|INSTRUCTION_OPERAND|REFERENCED_DATA_CANDIDATE|UNREACHED_UNKNOWN)\\]$")
        val temporary = File(file.parentFile, file.name + ".annotating.tmp")

        try {
            file.bufferedReader(Charsets.UTF_8).useLines { lines ->
                temporary.bufferedWriter(Charsets.UTF_8).use { writer ->
                    lines.forEach { originalLine ->
                        val line = originalLine.replace(statusSuffix, "")
                        val match = rowPattern.matchEntire(line)
                        if (match == null) {
                            writer.appendLine(line)
                        } else {
                            val bank = match.groupValues[1].removePrefix("bank").toIntOrNull()
                            val offset = match.groupValues[2].toIntOrNull(16)
                            val absolute = if (bank != null && offset != null) bank * BANK_16K + offset else -1
                            val bytes = match.groupValues[3].trim()
                                .split(Regex("\\s+"))
                                .mapNotNull { it.toIntOrNull(16) }
                            when {
                                absolute in reachableStarts -> {
                                    writer.appendLine(line + "  ; [REACHABLE_CODE]")
                                }
                                absolute in reachableInstructionBytes -> {
                                    writer.append(match.groupValues[1]).append("+").append(match.groupValues[2])
                                    writer.append("  .byte ")
                                    writer.append(bytes.joinToString(", ") { "0x" + hex(it, 2) })
                                    writer.appendLine("  ; [INSTRUCTION_OPERAND]")
                                }
                                absolute in referencedDataBytes -> {
                                    writer.append(match.groupValues[1]).append("+").append(match.groupValues[2])
                                    writer.append("  .byte ")
                                    writer.append(bytes.joinToString(", ") { "0x" + hex(it, 2) })
                                    writer.appendLine("  ; [REFERENCED_DATA_CANDIDATE]")
                                }
                                else -> {
                                    writer.append(match.groupValues[1]).append("+").append(match.groupValues[2])
                                    writer.append("  .byte ")
                                    writer.append(bytes.joinToString(", ") { "0x" + hex(it, 2) })
                                    writer.appendLine("  ; [UNREACHED_UNKNOWN]")
                                }
                            }
                        }
                    }
                }
            }
            temporary.copyTo(file, overwrite = true)
        } finally {
            if (temporary.exists()) temporary.delete()
        }
    }

    private fun functionName(
        function: FunctionAnalysis,
        result: Result
    ): String {
        val vectorRoots = function.roots.joinToString(" ").lowercase(Locale.ROOT)
        if ("vector reset" in vectorRoots) return "reset"
        if ("vector nmi" in vectorRoots) return "nmi_handler"
        if ("vector irq/brk" in vectorRoots) return "irq_handler"
        val refs = result.hardwareAccesses.filter { it.bank == function.bank && it.instructionAddress in function.instructions.map { instruction -> instruction.address }.toSet() }
        return when {
            refs.any { it.registerAddress == 0x4016 } -> "controller_io_" + hex(function.startAddress, 4)
            refs.any { it.registerAddress == 0x4014 } -> "oam_dma_" + hex(function.startAddress, 4)
            refs.any { it.registerAddress in 0x2000..0x2007 } -> "ppu_io_" + hex(function.startAddress, 4)
            refs.any { it.registerAddress in 0x4000..0x4017 } -> "apu_io_" + hex(function.startAddress, 4)
            else -> "subroutine_" + function.id.lowercase(Locale.ROOT)
        }
    }

    private fun hardwareNames(): Map<Int, String> = linkedMapOf(
        0x2000 to "NES_PPUCTRL",
        0x2001 to "NES_PPUMASK",
        0x2002 to "NES_PPUSTATUS",
        0x2003 to "NES_OAMADDR",
        0x2004 to "NES_OAMDATA",
        0x2005 to "NES_PPUSCROLL",
        0x2006 to "NES_PPUADDR",
        0x2007 to "NES_PPUDATA",
        0x4000 to "NES_APU_PULSE1_CTRL",
        0x4001 to "NES_APU_PULSE1_SWEEP",
        0x4002 to "NES_APU_PULSE1_TIMER_LO",
        0x4003 to "NES_APU_PULSE1_TIMER_HI",
        0x4004 to "NES_APU_PULSE2_CTRL",
        0x4005 to "NES_APU_PULSE2_SWEEP",
        0x4006 to "NES_APU_PULSE2_TIMER_LO",
        0x4007 to "NES_APU_PULSE2_TIMER_HI",
        0x4008 to "NES_APU_TRIANGLE_CTRL",
        0x400A to "NES_APU_TRIANGLE_TIMER_LO",
        0x400B to "NES_APU_TRIANGLE_TIMER_HI",
        0x400C to "NES_APU_NOISE_CTRL",
        0x400E to "NES_APU_NOISE_PERIOD",
        0x400F to "NES_APU_NOISE_LENGTH",
        0x4010 to "NES_DMC_CTRL",
        0x4011 to "NES_DMC_DIRECT_LOAD",
        0x4012 to "NES_DMC_SAMPLE_ADDRESS",
        0x4013 to "NES_DMC_SAMPLE_LENGTH",
        0x4014 to "NES_OAM_DMA",
        0x4015 to "NES_APU_STATUS",
        0x4016 to "NES_CONTROLLER_1",
        0x4017 to "NES_APU_FRAME_COUNTER"
    )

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
