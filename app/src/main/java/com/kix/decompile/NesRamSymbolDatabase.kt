package com.kix.decompile

import org.json.JSONObject
import java.io.File
import java.util.Locale

/**
 * Project-local NES RAM names. The built-in entries are explicitly marked as
 * analyst hints supplied for the current investigation, not universal NES ABI.
 *
 * Optional file: <project>/input/nes-symbols.json
 * {
 *   "symbols": [
 *     {"address":"0x0770","name":"GAME_MODE","description":"Main game state"}
 *   ]
 * }
 */
internal object NesRamSymbolDatabase {
    data class Symbol(
        val name: String,
        val description: String,
        val confidence: String
    )

    /**
     * Derives conservative role candidates from repeated instruction-level access patterns.
     * Names are explicitly marked AUTO_*_CANDIDATE and are never presented as facts.
     */
    fun infer(result: NesControlFlowAnalyzer.Result): Map<Int, Symbol> {
        data class Stats(
            var reads: Int = 0,
            var writes: Int = 0,
            var increments: Int = 0,
            var comparisons: Int = 0,
            var masks: Int = 0,
            var arithmetic: Int = 0,
            var indexed: Int = 0,
            var pointerUse: Int = 0,
            val constants: MutableSet<Int> = linkedSetOf(),
            val operations: MutableSet<String> = linkedSetOf()
        )

        val stats = linkedMapOf<Int, Stats>()
        val store = setOf("STA", "STX", "STY", "SAX", "AHX", "TAS", "SHX", "SHY")
        val rmw = setOf("INC", "DEC", "ASL", "LSR", "ROL", "ROR", "SLO", "RLA", "SRE", "RRA", "DCP", "ISC")
        val loads = setOf("LDA", "LDX", "LDY", "CMP", "CPX", "CPY", "BIT", "ADC", "SBC", "AND", "ORA", "EOR")

        fun baseAddress(instruction: NesControlFlowAnalyzer.Instruction): Int? {
            val lo = instruction.bytes.getOrNull(1) ?: return null
            val hi = instruction.bytes.getOrElse(2) { 0 }
            return when (instruction.mode) {
                "zp", "zpx", "zpy", "indx", "indy" -> lo
                "abs", "abx", "aby" -> lo or (hi shl 8)
                else -> null
            }?.takeIf { it in 0x0000..0x07FF }
        }

        result.functions.forEach { function ->
            var lastLoadedRam: Int? = null
            function.instructions.forEach { instruction ->
                val address = baseAddress(instruction)
                if (instruction.mode == "indx" || instruction.mode == "indy") {
                    val pointer = instruction.bytes.getOrNull(1)
                    if (pointer != null && pointer in 0..0xFF) {
                        stats.getOrPut(pointer) { Stats() }.pointerUse++
                        stats.getOrPut((pointer + 1) and 0xFF) { Stats() }.pointerUse++
                    }
                }
                if (address != null) {
                    val item = stats.getOrPut(address) { Stats() }
                    item.operations.add(instruction.mnemonic)
                    when {
                        instruction.mnemonic in store -> item.writes++
                        instruction.mnemonic in rmw -> { item.reads++; item.writes++ }
                        instruction.mnemonic in loads -> item.reads++
                    }
                    if (instruction.mode in setOf("abx", "aby", "zpx", "zpy")) item.indexed++
                    if (instruction.mnemonic == "INC" || instruction.mnemonic == "DEC") item.increments++
                    if (instruction.mnemonic == "ADC" || instruction.mnemonic == "SBC") item.arithmetic++
                    if (instruction.mnemonic in setOf("LDA", "LDX", "LDY")) lastLoadedRam = address
                }

                if (instruction.mode == "imm" && instruction.bytes.size >= 2) {
                    val constant = instruction.bytes[1] and 0xFF
                    val previous = lastLoadedRam?.let { stats[it] }
                    when (instruction.mnemonic) {
                        "CMP", "CPX", "CPY" -> if (previous != null) {
                            previous.comparisons++
                            previous.constants.add(constant)
                            previous.operations.add("COMPARE_IMMEDIATE")
                        }
                        "AND", "ORA", "EOR" -> if (previous != null) {
                            previous.masks++
                            previous.constants.add(constant)
                            previous.operations.add("BIT_MASK_IMMEDIATE")
                        }
                        "ADC", "SBC" -> if (previous != null) {
                            previous.arithmetic++
                            previous.constants.add(constant)
                        }
                    }
                } else if (instruction.mnemonic in setOf("JSR", "JMP", "RTS", "RTI", "BRK")) {
                    lastLoadedRam = null
                }
            }
        }

        return stats.mapNotNull { (address, item) ->
            if (item.reads == 0 && item.writes == 0 && item.pointerUse == 0) return@mapNotNull null
            val (role, confidence) = when {
                item.pointerUse >= 2 -> "POINTER_BYTE_CANDIDATE" to "AUTO_MEDIUM"
                item.increments >= 2 && item.writes >= 2 && item.comparisons >= 1 ->
                    "COUNTER_CANDIDATE" to "AUTO_HIGH"
                item.comparisons >= 2 && item.constants.size >= 2 ->
                    "STATE_OR_MODE_CANDIDATE" to "AUTO_MEDIUM"
                item.masks >= 2 -> "BITFIELD_CANDIDATE" to "AUTO_MEDIUM"
                item.indexed >= 2 -> "INDEXED_ARRAY_VALUE_CANDIDATE" to "AUTO_LOW"
                item.arithmetic >= 2 && item.writes > 0 ->
                    "POSITION_OR_VELOCITY_CANDIDATE" to "AUTO_LOW"
                item.writes > 0 && item.reads > 0 -> "MUTABLE_GAME_STATE_CANDIDATE" to "AUTO_LOW"
                else -> "RAM_BYTE_CANDIDATE" to "AUTO_LOW"
            }
            val name = "NES_RAM_" + role.removeSuffix("_CANDIDATE") +
                "_CANDIDATE_" + address.toString(16).uppercase(Locale.ROOT).padStart(4, '0')
            address to Symbol(
                name,
                "Automatic access-pattern candidate: $role; reads=\${item.reads}, writes=\${item.writes}, " +
                    "inc/dec=\${item.increments}, comparisons=\${item.comparisons}, masks=\${item.masks}, " +
                    "indexed=\${item.indexed}, pointer-use=\${item.pointerUse}. Verify against the ROM/runtime.",
                confidence
            )
        }.toMap()
    }

    fun load(inputDirectory: File?): Map<Int, Symbol> {
        val symbols = linkedMapOf(
            0x0770 to Symbol(
                "NES_GAME_MODE_HINT",
                "Game mode/state RAM byte (analyst-provided hint; verify for this ROM)",
                "ANALYST_HINT"
            ),
            0x0774 to Symbol(
                "NES_FRAME_STATE_HINT",
                "Frame counter/state RAM byte (analyst-provided hint; verify for this ROM)",
                "ANALYST_HINT"
            )
        )

        val file = inputDirectory?.let { File(it, "nes-symbols.json") } ?: return symbols
        if (!file.isFile) return symbols

        runCatching {
            val root = JSONObject(file.readText(Charsets.UTF_8))
            val entries = root.optJSONArray("symbols") ?: return@runCatching
            for (index in 0 until entries.length()) {
                val item = entries.optJSONObject(index) ?: continue
                val rawAddress = item.opt("address") ?: continue
                val address = when (rawAddress) {
                    is Number -> rawAddress.toInt()
                    else -> rawAddress.toString().trim()
                        .removePrefix("\$").removePrefix("0x").removePrefix("0X")
                        .toIntOrNull(16) ?: continue
                }
                if (address !in 0x0000..0x07FF) continue

                val rawName = item.optString("name", "").trim()
                if (rawName.isBlank()) continue
                val safe = rawName.uppercase(Locale.ROOT)
                    .replace(Regex("[^A-Z0-9_]+"), "_")
                    .trim('_')
                if (safe.isBlank()) continue
                val macro = if (safe.startsWith("NES_")) safe else "NES_" + safe
                symbols[address] = Symbol(
                    macro,
                    item.optString("description", "Project-local RAM symbol").trim(),
                    item.optString("confidence", "PROJECT_OVERRIDE").trim()
                )
            }
        }
        return symbols
    }
}
