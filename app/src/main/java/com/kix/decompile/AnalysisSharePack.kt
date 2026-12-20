package com.kix.decompile

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Creates a selectable, text-only share archive with per-file and total-size limits. */
internal object AnalysisSharePack {
    private const val MAX_FILES = 240
    private const val MAX_TOTAL_BYTES = 12L * 1024L * 1024L
    private const val MAX_SINGLE_FILE_BYTES = 1500L * 1024L
    private val allowed = setOf("txt", "asm", "c", "h", "md", "json", "png", "r2")

    data class ShareCandidate(
        val relativePath: String,
        val sizeBytes: Long
    )

    fun listCandidates(projectFolder: File): List<ShareCandidate> {
        val outputRoot = File(projectFolder, "output")
        require(outputRoot.isDirectory) { "Run an analyzer first; no output folder exists yet." }
        val canonicalRoot = outputRoot.canonicalFile
        return outputRoot.walkTopDown()
            .filter { file ->
                if (!file.isFile || file.extension.lowercase(Locale.ROOT) !in allowed) return@filter false
                val canonical = runCatching { file.canonicalFile }.getOrNull() ?: return@filter false
                val insideRoot = canonical.path.startsWith(canonicalRoot.path + File.separator)
                val size = file.length()
                insideRoot && size in 1..MAX_SINGLE_FILE_BYTES
            }
            .map { file ->
                ShareCandidate(
                    relativePath = file.relativeTo(outputRoot).invariantSeparatorsPath,
                    sizeBytes = file.length()
                )
            }
            .sortedBy { it.relativePath.lowercase(Locale.ROOT) }
            .take(MAX_FILES)
            .toList()
    }

    fun create(projectFolder: File, selectedRelativePaths: Set<String>): File {
        require(selectedRelativePaths.isNotEmpty()) { "Select at least one report, Assembly, or C file." }
        val outputRoot = File(projectFolder, "output")
        require(outputRoot.isDirectory) { "Run an analyzer first; no output folder exists yet." }
        val candidates = listCandidates(projectFolder).associateBy { it.relativePath }
        val selected = selectedRelativePaths.mapNotNull { candidates[it] }
        require(selected.isNotEmpty()) { "The selected files are no longer available. Reopen the file selector." }

        val destination = File(outputRoot, "analysis-share.zip")
        val canonicalRoot = outputRoot.canonicalFile
        var writtenFiles = 0
        var totalBytes = 0L
        val included = mutableListOf<String>()
        val skipped = mutableListOf<String>()

        destination.parentFile?.let { if (!it.exists()) it.mkdirs() }
        ZipOutputStream(FileOutputStream(destination)).use { zip ->
            val readme = buildString {
                appendLine("DecompileKIX · SELECTABLE SHARE PACK")
                appendLine("====================================")
                appendLine("Contains selected reports, Assembly, pseudo-C, CHR tile preview PNGs, and radare2 .r2 import scripts.")
                appendLine("Raw ROM/ISO/ELF inputs, extracted binary assets and microcode files are excluded.")
                appendLine("The structured pseudo-C is a conservative control-flow reconstruction, not the original game's source.")
                appendLine("The app keeps the imported original file in the project input folder.")
                appendLine()
            }
            zip.putNextEntry(ZipEntry("SHARE-PACK-README.txt"))
            zip.write(readme.toByteArray(Charsets.UTF_8))
            zip.closeEntry()

            selected.forEach { candidate ->
                val file = File(outputRoot, candidate.relativePath)
                val canonical = runCatching { file.canonicalFile }.getOrNull()
                val size = file.length()
                val safe = canonical != null &&
                    canonical.path.startsWith(canonicalRoot.path + File.separator) &&
                    file.isFile && size in 1..MAX_SINGLE_FILE_BYTES
                if (!safe || writtenFiles >= MAX_FILES || size > MAX_TOTAL_BYTES - totalBytes) {
                    skipped.add(candidate.relativePath)
                    return@forEach
                }

                zip.putNextEntry(ZipEntry(candidate.relativePath))
                FileInputStream(file).use { input ->
                    val buffer = ByteArray(32 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        zip.write(buffer, 0, count)
                    }
                }
                zip.closeEntry()
                included.add(candidate.relativePath)
                writtenFiles++
                totalBytes += size
            }

            val index = buildString {
                appendLine("DECOMPILEKIX SHARE PACK INDEX")
                appendLine("Files included: " + writtenFiles)
                appendLine("Uncompressed file bytes: " + totalBytes)
                appendLine("Per-file limit: " + MAX_SINGLE_FILE_BYTES + " bytes")
                appendLine("Total uncompressed limit: " + MAX_TOTAL_BYTES + " bytes")
                appendLine()
                appendLine("Included:")
                included.forEach { appendLine("- " + it) }
                if (skipped.isNotEmpty()) {
                    appendLine()
                    appendLine("Skipped because of size, safety, or archive limits:")
                    skipped.forEach { appendLine("- " + it) }
                }
            }
            zip.putNextEntry(ZipEntry("SHARE-PACK-INDEX.txt"))
            zip.write(index.toByteArray(Charsets.UTF_8))
            zip.closeEntry()
        }
        return destination
    }
}
