package com.kix.decompile

import android.os.Process
import java.io.File
import java.util.Locale

/** Optional Capstone MOS65XX cross-check. It never expands control flow. */
internal object NesCapstoneAudit {
    private const val BANK_BYTES = 0x4000
    private const val CPU_BASE = 0x8000
    private data class Decoded(val bytes: String, val mnemonic: String, val size: Int)

    fun run(prgBytes: ByteArray, result: NesControlFlowAnalyzer.Result, outputDirectory: File): String {
        val report = File(outputDirectory, "nes-capstone-audit.txt")
        if (!NativeCapstone.isAvailable) {
            val message = "Capstone native library unavailable; internal 6502 decoder remains active."
            report.writeText("DecompileKIX · CAPSTONE MOS65XX AUDIT\n$message\n", Charsets.UTF_8)
            return message
        }
        // MOS65XX had a reported ARMv7 crash in Capstone v5. Until v6 is runtime-tested
        // on 32-bit Android devices, use the second-opinion backend only in a 64-bit process.
        if (!Process.is64Bit()) {
            val message = "Capstone 6502 cross-check skipped on this 32-bit process for stability."
            report.writeText(buildString {
                appendLine("DecompileKIX · CAPSTONE MOS65XX AUDIT")
                appendLine(NativeCapstone.version())
                appendLine(message)
                appendLine("The mapper-aware internal decoder was used; no Capstone call was made.")
            }, Charsets.UTF_8)
            return message
        }

        return runCatching {
            val rows = HashMap<Int, Decoded>()
            var errorRows = 0
            val bankCount = (prgBytes.size + BANK_BYTES - 1) / BANK_BYTES
            for (bank in 0 until bankCount) {
                val start = bank * BANK_BYTES
                val end = minOf(prgBytes.size, start + BANK_BYTES)
                val chunk = prgBytes.copyOfRange(start, end)
                val output = NativeCapstone.disassemble(
                    chunk, CPU_BASE.toLong(), NativeCapstone.ARCH_MOS65XX, NativeCapstone.MODE_MOS65XX_6502, 20000
                )
                output.lineSequence().forEach { line ->
                    if (line.isBlank()) return@forEach
                    if (line.startsWith("#")) { errorRows++; return@forEach }
                    val columns = line.split('\t')
                    if (columns.size < 6) return@forEach
                    val address = columns[0].removePrefix("0x").toLongOrNull(16) ?: return@forEach
                    val local = (address - CPU_BASE).toInt()
                    val size = columns[5].toIntOrNull() ?: return@forEach
                    if (local !in 0 until (end - start) || size !in 1..3) return@forEach
                    rows[start + local] = Decoded(columns[1].uppercase(Locale.ROOT), columns[2], size)
                }
            }

            val reachable = result.functions.asSequence().flatMap { it.instructions.asSequence() }
                .distinctBy { it.bank * BANK_BYTES + it.offset }.toList()
            var compared = 0
            var matches = 0
            var mismatches = 0
            var missingBoundary = 0
            val details = mutableListOf<String>()
            reachable.forEach { insn ->
                val physical = insn.bank * BANK_BYTES + insn.offset
                val decoded = rows[physical]
                if (decoded == null) { missingBoundary++; return@forEach }
                compared++
                val raw = insn.bytes.joinToString(" ") { "%02X".format(it) }
                if (decoded.size == insn.bytes.size && decoded.bytes == raw) {
                    matches++
                } else {
                    mismatches++
                    if (details.size < 160) details.add(
                        "bank${insn.bank}+0x%04X".format(insn.offset) +
                            " CPU=0x%04X".format(insn.address) +
                            " internal=${insn.mnemonic}/${insn.bytes.size}" +
                            " capstone=${decoded.mnemonic}/${decoded.size} bytes=${decoded.bytes}"
                    )
                }
            }
            val message = "Capstone cross-checked $compared reachable instruction boundaries: $matches match, $mismatches differ."
            report.writeText(buildString {
                appendLine("DecompileKIX · CAPSTONE MOS65XX AUDIT")
                appendLine("Engine: " + NativeCapstone.version())
                appendLine("Architecture: MOS65XX / MOS 6502")
                appendLine("PRG banks: $bankCount")
                appendLine("Reachable unique physical instructions: ${reachable.size}")
                appendLine("Compared at matching linear-sweep boundaries: $compared")
                appendLine("Byte/length matches: $matches")
                appendLine("Mismatches: $mismatches")
                appendLine("No matching linear boundary: $missingBoundary")
                appendLine("Native decoder error rows: $errorRows")
                appendLine()
                appendLine("MISMATCH DETAILS (capped at 160)")
                if (details.isEmpty()) appendLine("No byte/length mismatches at compared boundaries.")
                details.forEach { appendLine(it) }
                appendLine()
                appendLine("Linear sweep is used only for decoder comparison. It never marks bytes as reachable code.")
                appendLine("Mapper-aware Kotlin analysis remains authoritative.")
            }, Charsets.UTF_8)
            message
        }.getOrElse { error ->
            val message = "Capstone MOS65XX audit failed safely: " + (error.message ?: error.javaClass.simpleName)
            report.writeText("DecompileKIX · CAPSTONE MOS65XX AUDIT\n$message\nInternal decoder results were retained.\n", Charsets.UTF_8)
            message
        }
    }
}
