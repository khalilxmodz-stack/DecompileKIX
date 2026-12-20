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
