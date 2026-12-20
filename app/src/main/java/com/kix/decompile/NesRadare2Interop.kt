package com.kix.decompile

import java.io.File
import java.util.Locale

/** Exports mapper-aware findings into an external radare2/libr script. */
internal object NesRadare2Interop {
    private const val BANK_BYTES = 0x4000

    fun write(prgFile: File, result: NesControlFlowAnalyzer.Result, outputDirectory: File): String {
        require(prgFile.isFile) { "Extracted PRG-ROM file is missing for radare2 export." }
        val script = File(outputDirectory, "nes-radare2-analysis.r2")
        val index = File(outputDirectory, "nes-radare2-import.txt")
        val unique = result.functions.asSequence().flatMap { it.instructions.asSequence() }
            .distinctBy { it.bank * BANK_BYTES + it.offset }.toList()

        script.writeText(buildString {
            appendLine("# DecompileKIX -> radare2/libr 6502 interoperability")
            appendLine("# Run: r2 -i nes-radare2-analysis.r2 prg-rom.bin")
            appendLine("# Physical PRG offsets are used; mapper banks are not a flat CPU address space.")
            appendLine("e asm.arch=6502")
            appendLine("e asm.cpu=2a03")
            appendLine("e anal.arch=6502")
            appendLine("e anal.cpu=2a03")
            appendLine("e cfg.bigendian=false")
            appendLine("e asm.bytes=true")
            appendLine("# No full auto-analysis sweep is run here: PRG data and switched mapper banks must not be blindly decoded as code.")
            appendLine("# Only DecompileKIX's vector-reachable function starts are explicitly imported.")
            appendLine()
            appendLine("# Vector entry candidates from DecompileKIX")
            result.entries.forEach { entry ->
                entry.candidates.forEachIndexed { index, loc ->
                    val offset = loc.bank * BANK_BYTES + loc.offset
                    val flag = safeName("nes_${entry.name.lowercase(Locale.ROOT)}_$index")
                    appendLine("f $flag @ 0x${hex(offset)}")
                    appendLine("af @ 0x${hex(offset)}")
                }
            }
            appendLine()
            appendLine("# Mapper-aware function starts from DecompileKIX")
            result.functions.sortedWith(compareBy({ it.bank }, { it.startAddress })).forEach { function ->
                val first = function.instructions.minByOrNull { it.offset } ?: return@forEach
                val offset = first.bank * BANK_BYTES + first.offset
                val flag = safeName("kix_${function.id.lowercase(Locale.ROOT)}")
                appendLine("f $flag @ 0x${hex(offset)}")
                appendLine("af @ 0x${hex(offset)}")
            }
            appendLine()
            appendLine("# Heuristic jump-table edges: compare these with radare2's analysis.")
            result.flowEdges.filter { it.kind.startsWith("JUMP_TABLE_") }.forEach { edge ->
                val from = result.functions.firstOrNull { it.id == edge.functionId }
                    ?.instructions?.firstOrNull { it.bank == edge.fromBank && it.address == edge.fromAddress }
                    ?: return@forEach
                val toBank = edge.toBank ?: return@forEach
                val toAddress = edge.toAddress ?: return@forEach
                val target = result.functions.asSequence().flatMap { it.instructions.asSequence() }
                    .firstOrNull { it.bank == toBank && it.address == toAddress } ?: return@forEach
                appendLine("# ${edge.kind}: physical 0x${hex(from.bank * BANK_BYTES + from.offset)} -> 0x${hex(target.bank * BANK_BYTES + target.offset)}")
            }
            appendLine()
            appendLine("# Useful commands: afl; axt; pdf @ <function-offset>; agf @ <function-offset>")
        }, Charsets.UTF_8)

        index.writeText(buildString {
            appendLine("DecompileKIX · RADARE2 / LIBR INTEROPERABILITY")
            appendLine("Script: ${script.name}")
            appendLine("PRG file: ${prgFile.name} (${prgFile.length()} bytes)")
            appendLine("Unique reachable physical instructions imported: ${unique.size}")
            appendLine("Vector entry candidates: ${result.entries.sumOf { it.candidates.size }}")
            appendLine("Function starts: ${result.functions.size}")
            appendLine("Jump-table candidate edges: ${result.flowEdges.count { it.kind.startsWith("JUMP_TABLE_") }}")
            appendLine()
            appendLine("Run: r2 -i nes-radare2-analysis.r2 prg-rom.bin")
            appendLine()
            appendLine("This is script-level interoperability; libr is not bundled or statically linked in the APK.")
            appendLine("radare2 core is LGPLv3; plugins may carry separate licenses. It is not BSD-licensed.")
            appendLine("The script imports mapped physical PRG offsets and avoids global aaa to reduce false data-as-code discoveries.")
        }, Charsets.UTF_8)
        return "Exported ${unique.size} physical instructions and ${result.functions.size} function flags for radare2/libr."
    }

    private fun safeName(value: String): String =
        value.replace(Regex("[^A-Za-z0-9_.-]+"), "_").take(96)

    private fun hex(value: Int): String = value.toString(16).uppercase(Locale.ROOT).padStart(8, '0')
}
