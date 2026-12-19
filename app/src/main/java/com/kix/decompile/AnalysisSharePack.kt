package com.kix.decompile

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Builds a small text-only archive that is easy to attach or share. */
internal object AnalysisSharePack {
    private const val MAX_FILES = 600
    private const val MAX_TOTAL_BYTES = 32L * 1024L * 1024L
    private val allowed = setOf("txt", "asm", "c", "h", "md", "json")

    fun create(projectFolder: File): File {
        val outputRoot = File(projectFolder, "output")
        require(outputRoot.isDirectory) { "Run an analyzer first; no output folder exists yet." }
        val destination = File(outputRoot, "analysis-share.zip")
        val canonicalDestination = destination.canonicalFile
        val files = outputRoot.walkTopDown()
            .filter { file ->
                file.isFile &&
                    file.canonicalFile != canonicalDestination &&
                    file.extension.lowercase(Locale.ROOT) in allowed
            }
            .take(MAX_FILES + 1)
            .toList()
        require(files.isNotEmpty()) { "No text reports, Assembly or pseudo-C files were found." }

        var writtenFiles = 0
        var totalBytes = 0L
        destination.parentFile?.let { if (!it.exists()) it.mkdirs() }
        ZipOutputStream(FileOutputStream(destination)).use { zip ->
            val readme = buildString {
                appendLine("DecompileKIX · SHARE PACK")
                appendLine("=========================")
                appendLine("This archive contains text reports, Assembly listings and generated pseudo-C.")
                appendLine("Raw game ROMs, ISOs, ELF files, extracted media and binary microcode are excluded.")
                appendLine("Pseudo-C is an approximation produced from machine instructions; it is not original source.")
                appendLine("The app keeps the original imported game file in the project input folder.")
                appendLine()
                appendLine("Included files:")
            }
            zip.putNextEntry(ZipEntry("SHARE-PACK-README.txt"))
            zip.write(readme.toByteArray(Charsets.UTF_8))
            zip.closeEntry()

            for (file in files) {
                if (writtenFiles >= MAX_FILES || totalBytes >= MAX_TOTAL_BYTES) break
                val size = file.length()
                if (size <= 0 || size > MAX_TOTAL_BYTES - totalBytes) continue
                val relative = file.relativeTo(outputRoot).invariantSeparatorsPath
                zip.putNextEntry(ZipEntry(relative))
                FileInputStream(file).use { input ->
                    val buffer = ByteArray(32 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        zip.write(buffer, 0, count)
                    }
                }
                zip.closeEntry()
                writtenFiles++
                totalBytes += size
            }

            val footer = buildString {
                appendLine()
                appendLine("Files included: $writtenFiles")
                appendLine("Uncompressed text bytes: $totalBytes")
                if (files.size > MAX_FILES) appendLine("File limit reached; some reports were omitted.")
                if (totalBytes >= MAX_TOTAL_BYTES) appendLine("Size limit reached; some reports were omitted.")
            }
            zip.putNextEntry(ZipEntry("SHARE-PACK-INDEX.txt"))
            zip.write(footer.toByteArray(Charsets.UTF_8))
            zip.closeEntry()
        }
        return destination
    }
}
