package com.kix.decompile
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.util.Locale

/**
 * Finds VIF MPG uploads and extracts their following 64-bit VU instruction pairs.
 * Every candidate is retained as raw bytes beside its disassembly.
 */
internal object Ps2VuMicroAnalyzer {
    private const val MPG = 0x4A
    private const val MAX_ADDRESS = 2048
    private const val MAX_FILE_SIZE = 256L * 1024L * 1024L
    private const val MAX_FILES = 2000
    private const val MAX_CANDIDATES = 128

    private data class Candidate(
        val source: File, val commandOffset: Long, val dataOffset: Long,
        val count: Int, val address: Int, val data: ByteArray, val score: Int
    )

    fun scanFile(input: File, output: File): String {
        require(input.isFile) { "The PS2 input file is missing." }
        ensureDirectory(output)
        return save(scan(input), output, listOf(input.name))
    }

    fun scanDirectory(root: File, output: File): String {
        require(root.isDirectory) { "Extract the disc image before scanning its files." }
        ensureDirectory(output)
        val files = root.walkTopDown()
            .onEnter { it == root || !it.name.equals("ps2-vu", true) }
            .filter { it.isFile && it.length() in 4..MAX_FILE_SIZE }
            .take(MAX_FILES).toList()
        val candidates = mutableListOf<Candidate>()
        val names = mutableListOf<String>()
        for (file in files) {
            val found = runCatching { scan(file) }.getOrDefault(emptyList())
            if (found.isNotEmpty()) {
                candidates.addAll(found)
                names.add(file.relativeTo(root).path)
            }
            if (candidates.size >= 1024) break
        }
        return save(candidates, output, names)
    }

    private fun ensureDirectory(file: File) {
        if (!file.exists() && !file.mkdirs()) error("Could not create output directory.")
    }

    private fun scan(input: File): List<Candidate> {
        if (!input.isFile || input.length() !in 12..MAX_FILE_SIZE) return emptyList()
        val found = mutableListOf<Candidate>()
        RandomAccessFile(input, "r").use { raf ->
            var offset = 0L
            while (offset + 4 <= raf.length() && found.size < MAX_CANDIDATES) {
                raf.seek(offset)
                val command = readU32(raf)
                val opcode = ((command ushr 24) and 0x7F).toInt()
                if (opcode != MPG) { offset += 4; continue }
                val encodedCount = ((command ushr 16) and 0xFF).toInt()
                val count = if (encodedCount == 0) 256 else encodedCount
                val address = (command and 0xFFFF).toInt()
                val dataOffset = offset + 4
                val byteCount = count.toLong() * 8
                val valid = count in 1..256 && address in 0 until MAX_ADDRESS &&
                    address.toLong() + count <= MAX_ADDRESS &&
                    dataOffset <= raf.length() && byteCount <= raf.length() - dataOffset
                if (!valid) { offset += 4; continue }
                val payload = ByteArray(byteCount.toInt())
                raf.seek(dataOffset)
                raf.readFully(payload)
                val score = score(payload, count)
                if (score >= 55) {
                    found.add(Candidate(input, offset, dataOffset, count, address, payload, score))
                    offset = dataOffset + byteCount
                } else offset += 4
            }
        }
        return found
    }

    private fun score(data: ByteArray, count: Int): Int {
        if (data.all { it.toInt() == 0 }) return 0
        val sample = minOf(16, count)
        var known = 0
        repeat(sample) { index ->
            val lower = u32(data, index * 8).toInt()
            val upper = u32(data, index * 8 + 4).toInt()
            if (R5900Decoder.isKnownVuMicroPair(lower, upper)) known++
        }
        return if (sample == 0) 0 else known * 100 / sample
    }

    private fun save(candidates: List<Candidate>, output: File, scanned: List<String>): String {
        val asm = File(output, "vu-micro-programs.asm")
        var pairs = 0
        asm.bufferedWriter(Charsets.UTF_8).use { writer ->
            writer.appendLine("; DecompileKIX · PS2 VU Micro Mode")
            writer.appendLine("; Source: VIF MPG (0x4A) packets; pair order is Upper | Lower.")
            writer.appendLine("; Unrecognized encodings are emitted as raw words.")
            writer.appendLine()
            candidates.forEachIndexed { index, candidate ->
                val name = "vu-micro-%03d".format(Locale.ROOT, index + 1)
                FileOutputStream(File(output, "$name.bin")).use { it.write(candidate.data) }
                writer.appendLine("; ===== $name =====")
                writer.appendLine("; Source: ${candidate.source.name}")
                writer.appendLine("; VIF command offset: 0x${hex(candidate.commandOffset)}")
                writer.appendLine("; Payload offset: 0x${hex(candidate.dataOffset)}")
                writer.appendLine("; VU instruction address: 0x${candidate.address.toString(16).uppercase(Locale.ROOT)}")
                writer.appendLine("; Instruction pairs: ${candidate.count}; plausibility score: ${candidate.score}%")
                writer.appendLine("; VU0/VU1 target unresolved unless VIF0/VIF1 DMA context is available.")
                writer.appendLine()
                repeat(candidate.count) { indexInProgram ->
                    val off = indexInProgram * 8
                    val lower = u32(candidate.data, off).toInt()
                    val upper = u32(candidate.data, off + 4).toInt()
                    val address = (candidate.address + indexInProgram) * 8
                    writer.append("0x").append(address.toString(16).uppercase(Locale.ROOT).padStart(4, '0'))
                        .append("  ").append(String.format(Locale.ROOT, "%08X %08X", upper, lower))
                        .append("  ").append(R5900Decoder.decodeVuMicroPair(lower, upper, address.toLong()))
                    writer.newLine()
                    pairs++
                }
                writer.appendLine()
            }
        }
        File(output, "summary.txt").writeText(buildString {
            appendLine("DecompileKIX · PS2 VU MICRO ANALYSIS")
            appendLine("VIF upload command: MPG (0x4A)")
            appendLine("Extracted candidate programs: ${candidates.size}")
            appendLine("64-bit instruction pairs: $pairs")
            appendLine("Source files with candidates: ${scanned.distinct().size}")
            scanned.distinct().take(250).forEach { appendLine("- $it") }
            appendLine()
            appendLine("Files: vu-micro-programs.asm and vu-micro-NNN.bin")
            appendLine("NUM=0 is interpreted as 256 instruction pairs.")
            appendLine("Limitations: no DMA chain reconstruction; VIF0/VIF1 routing can be ambiguous; compressed containers are not unpacked; scores are heuristic; unknown opcodes remain raw.")
        }, Charsets.UTF_8)
        return if (candidates.isEmpty()) {
            "No confident VIF MPG upload candidates found. Report saved to output/ps2-vu/summary.txt."
        } else {
            "VU Micro scan complete: ${candidates.size} programs / $pairs instruction pairs. Raw binaries and Assembly saved to output/ps2-vu/."
        }
    }

    private fun readU32(raf: RandomAccessFile): Long {
        val a = raf.read(); val b = raf.read(); val c = raf.read(); val d = raf.read()
        if (minOf(a, b, c, d) < 0) return 0
        return (a.toLong() and 255) or ((b.toLong() and 255) shl 8) or
            ((c.toLong() and 255) shl 16) or ((d.toLong() and 255) shl 24)
    }
    private fun u32(data: ByteArray, p: Int): Long =
        (data[p].toLong() and 255) or ((data[p + 1].toLong() and 255) shl 8) or
            ((data[p + 2].toLong() and 255) shl 16) or ((data[p + 3].toLong() and 255) shl 24)
    private fun hex(value: Long) = java.lang.Long.toHexString(value).uppercase(Locale.ROOT)
}
