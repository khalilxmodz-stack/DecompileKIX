package com.kix.decompile

import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.charset.Charset
import java.util.Locale

/**
 * Read-only ISO 9660 inspector/extractor.
 *
 * Supports ordinary 2048-byte ISO sectors and raw 2352-byte Mode 1 / Mode 2 Form 1
 * sectors. File data is copied in bounded chunks; the source image is never changed.
 */
object Iso9660Engine {
    private const val BLOCK_SIZE = 2048
    private const val MAX_ENTRIES = 40000
    private const val MAX_DEPTH = 32
    private const val COPY_BUFFER = 64 * 1024

    private data class Layout(
        val sectorSize: Int,
        val userDataOffset: Int,
        val description: String,
        val baseOffset: Long = 0L
    ) {
        fun offset(lba: Long): Long {
            require(lba >= 0 && lba <= Long.MAX_VALUE / sectorSize) { "Invalid ISO logical block address." }
            return baseOffset + lba * sectorSize + userDataOffset
        }
    }

    private data class ImageSource(
        val imageFile: File,
        val sectorSize: Int? = null,
        val userDataOffset: Int? = null,
        val baseOffset: Long = 0L,
        val description: String = "auto-detected"
    )

    private data class Extent(val lba: Long, val size: Long)

    private data class Entry(
        val name: String,
        val path: String,
        val isDirectory: Boolean,
        val extents: MutableList<Extent>,
        var size: Long,
        val flags: Int
    )

    fun cueReferencedFiles(cueFile: File): List<String> {
        if (!cueFile.isFile || !cueFile.extension.equals("cue", true)) return emptyList()
        val lines = runCatching { cueFile.readLines(Charsets.ISO_8859_1) }.getOrNull() ?: return emptyList()
        return lines.mapNotNull { rawLine ->
            val line = rawLine.trim()
            if (!line.startsWith("FILE ", ignoreCase = true)) return@mapNotNull null
            val firstQuote = line.indexOf('"')
            val secondQuote = if (firstQuote >= 0) line.indexOf('"', firstQuote + 1) else -1
            if (firstQuote < 0 || secondQuote <= firstQuote + 1) return@mapNotNull null
            val fileType = line.substring(secondQuote + 1).trim()
            if (fileType.isBlank()) return@mapNotNull null
            line.substring(firstQuote + 1, secondQuote)
                .replace(92.toChar(), '/')
                .trim()
                .takeIf { it.isNotBlank() }
        }.distinct()
    }

    fun supports(file: File): Boolean {
        if (!file.isFile) return false
        return runCatching {
            val source = resolveImageSource(file) ?: return@runCatching false
            val minimumDescriptorEnd = source.baseOffset + (source.sectorSize ?: BLOCK_SIZE).toLong() * 16L + 7L
            if (source.imageFile.length() < minimumDescriptorEnd) return@runCatching false
            RandomAccessFile(source.imageFile, "r").use { detectLayout(it, source) != null }
        }.getOrDefault(false)
    }

    fun inspectAndExtract(input: File, outputDirectory: File): String {
        require(input.isFile) { "The imported ISO image is missing." }
        val source = resolveImageSource(input) ?: throw IllegalArgumentException(
            "CUE sheet has no readable data track. Select a BIN/ISO image with a valid data track."
        )
        RandomAccessFile(source.imageFile, "r").use { raf ->
            val layout = detectLayout(raf, source) ?: throw IllegalArgumentException(
                "No ISO 9660 CD001 descriptor was found at logical sector 16. The file may not be an ISO image."
            )
            val pvd = findPrimaryDescriptor(raf, layout)
                ?: throw IllegalArgumentException("The image contains CD001 descriptors but no Primary Volume Descriptor.")
            val blockSize = u16le(pvd, 128)
            require(blockSize == BLOCK_SIZE) {
                "Unsupported ISO logical block size: $blockSize (this engine expects 2048 bytes)."
            }

            val volumeId = ascii(pvd, 40, 32).trim()
            val systemId = ascii(pvd, 8, 32).trim()
            val volumeBlocks = u32le(pvd, 80)
            val rootRecordLength = pvd[156].toInt() and 0xff
            require(rootRecordLength >= 34 && 156 + rootRecordLength <= pvd.size) {
                "The Primary Volume Descriptor has an invalid root directory record."
            }
            val rootRecord = parseRecord(pvd, 156, rootRecordLength)
                ?: throw IllegalArgumentException("Could not parse the ISO root directory.")
            require(rootRecord.isDirectory) { "The ISO root record is not a directory." }

            val allFiles = mutableListOf<Entry>()
            val allDirectories = mutableListOf<String>()
            val warnings = mutableListOf<String>()
            val visited = HashSet<Long>()
            var truncated = false

            fun walk(directory: Entry, parentPath: String, depth: Int) {
                if (depth > MAX_DEPTH) {
                    warnings.add("Directory depth limit reached at $parentPath")
                    truncated = true
                    return
                }
                val firstExtent = directory.extents.firstOrNull()?.lba ?: return
                if (!visited.add(firstExtent)) return
                val children = readDirectory(raf, layout, directory, parentPath)
                for (child in children) {
                    if (allFiles.size + allDirectories.size >= MAX_ENTRIES) {
                        warnings.add("Entry limit reached ($MAX_ENTRIES); remaining entries were not scanned.")
                        truncated = true
                        return
                    }
                    if (child.isDirectory) {
                        allDirectories.add(child.path)
                        walk(child, child.path, depth + 1)
                    } else {
                        allFiles.add(child)
                    }
                }
            }

            val root = Entry("", "", true, mutableListOf(Extent(
                u32le(pvd, 158), u32le(pvd, 166)
            )), u32le(pvd, 166), 2)
            walk(root, "", 0)

            val systemCnf = allFiles.firstOrNull {
                it.name.equals("SYSTEM.CNF", ignoreCase = true) ||
                    it.path.equals("SYSTEM.CNF", ignoreCase = true)
            }
            val cnfText = systemCnf?.let {
                readEntryPrefix(raf, layout, it, 64 * 1024).toString(Charset.forName("ISO-8859-1"))
            }.orEmpty()
            val bootMatch = Regex("(?im)^\\s*(BOOT2?)\\s*=\\s*(.+?)\\s*$").find(cnfText)
            val bootKey = bootMatch?.groupValues?.getOrNull(1)?.uppercase(Locale.ROOT)
            val bootLine = bootMatch?.groupValues?.getOrNull(2)?.trim()
            val bootPath = bootLine?.let { cleanBootPath(it) }
            val bootEntry = bootPath?.let { path ->
                allFiles.firstOrNull {
                    it.path.equals(path, ignoreCase = true) ||
                        it.name.equals(path.substringAfterLast('/'), ignoreCase = true)
                }
            }
            val bootLabel = bootKey ?: "BOOT/BOOT2"
            val bootValue = bootLine ?: "not present"
            val bootFamily = when (bootKey) {
                "BOOT" -> "PlayStation 1-style BOOT"
                "BOOT2" -> "PlayStation 2-style BOOT2"
                else -> "not identified"
            }
            val bootEntryLabel = bootEntry?.path ?: if (bootPath != null) "not found in disc tree" else "not identified"
            val irxFiles = allFiles.filter { it.name.endsWith(".IRX", ignoreCase = true) }

            val extractRoot = File(outputDirectory, "files")
            if (!extractRoot.exists() && !extractRoot.mkdirs()) {
                throw IllegalStateException("Could not create ISO extraction directory.")
            }
            val canonicalRoot = extractRoot.canonicalFile
            var extractedCount = 0
            var extractedBytes = 0L
            var skippedCount = 0
            val buffer = ByteArray(COPY_BUFFER)

            for (entry in allFiles) {
                if (entry.extents.any { !extentFits(raf, layout, it) }) {
                    warnings.add("Skipped out-of-range file extent: ${entry.path}")
                    skippedCount++
                    continue
                }
                val destination = File(canonicalRoot, entry.path.replace('/', File.separatorChar)).canonicalFile
                if (!destination.toPath().startsWith(canonicalRoot.toPath())) {
                    warnings.add("Skipped unsafe path: ${entry.path}")
                    skippedCount++
                    continue
                }
                if (destination.exists()) {
                    // Never overwrite a previously extracted or user-edited file.
                    skippedCount++
                    continue
                }
                destination.parentFile?.let { if (!it.exists()) it.mkdirs() }
                var wroteFile = false
                try {
                    FileOutputStream(destination).use { out ->
                        for (extent in entry.extents) {
                            copyLogicalExtent(raf, layout, extent, out, buffer) { count ->
                                extractedBytes += count.toLong()
                            }
                        }
                    }
                    extractedCount++
                    wroteFile = true
                } finally {
                    if (!wroteFile && destination.exists()) destination.delete()
                }
            }

            val expectedBytes = layout.baseOffset + volumeBlocks * layout.sectorSize.toLong()
            val completeness = if (raf.length() >= expectedBytes) {
                "The image is at least as large as the volume descriptor expects."
            } else {
                "WARNING: image is shorter than the volume descriptor expects by ${expectedBytes - raf.length()} bytes."
            }

            val report = buildString {
                appendLine("DecompileKIX · ISO 9660 ANALYSIS")
                appendLine("================================")
                appendLine("Input: ${input.name}")
                appendLine("Image file: " + source.imageFile.name)
                appendLine("Image size: " + source.imageFile.length() + " bytes")
                appendLine("Sector layout: " + layout.description)
                if (input.extension.equals("cue", true)) appendLine("CUE sheet: " + input.name + " (data track offset applied: " + layout.baseOffset + " bytes)")
                appendLine("Logical block size: $blockSize bytes")
                appendLine("Volume ID: ${volumeId.ifBlank { "(unnamed)" }}")
                appendLine("System ID: ${systemId.ifBlank { "(not set)" }}")
                appendLine("Volume blocks: $volumeBlocks")
                appendLine("Expected image size: $expectedBytes bytes")
                appendLine("Completeness: $completeness")
                appendLine()
                appendLine("FILESYSTEM")
                appendLine("Directories: ${allDirectories.size}")
                appendLine("Files: ${allFiles.size}")
                appendLine("IRX modules: ${irxFiles.size}")
                appendLine("Extracted this run: $extractedCount files, $extractedBytes bytes")
                appendLine("Skipped (existing/unsafe/invalid): $skippedCount")
                appendLine("Extracted directory: ${extractRoot.absolutePath}")
                appendLine()
                appendLine("CONSOLE BOOT METADATA")
                if (systemCnf == null) {
                    appendLine("SYSTEM.CNF: not found (this may be a non-console or data-only ISO).")
                } else {
                    appendLine("SYSTEM.CNF: found")
                    appendLine("$bootLabel: $bootValue")
                    appendLine("Disc boot family: $bootFamily")
                    appendLine("Boot executable: $bootEntryLabel")
                    bootPath?.let { appendLine("Boot path: $it") }
                    Regex("(?im)^\\s*(VER|VMODE)\\s*=\\s*(.+?)\\s*$").findAll(cnfText)
                        .forEach { appendLine("${it.groupValues[1].uppercase(Locale.ROOT)}: ${it.groupValues[2].trim()}") }
                }
                appendLine()
                appendLine("IRX MODULES")
                if (irxFiles.isEmpty()) appendLine("No .IRX files found in the directory tree.")
                else irxFiles.take(100).forEach { appendLine("- ${it.path} (${it.size} bytes)") }
                appendLine()
                appendLine("TOP-LEVEL DIRECTORY")
                val topItems = (allDirectories.map { it.substringBefore('/') + "/" } +
                    allFiles.map { it.path.substringBefore('/') })
                    .distinct().sorted()
                topItems.take(200).forEach { appendLine("- $it") }
                if (topItems.size > 200) appendLine("... ${topItems.size - 200} more entries")
                if (warnings.isNotEmpty()) {
                    appendLine()
                    appendLine("WARNINGS")
                    warnings.forEach { appendLine("- $it") }
                }
                if (truncated) appendLine("The directory scan was truncated by a safety limit.")
            }

            if (!outputDirectory.exists()) outputDirectory.mkdirs()
            val reportFile = File(outputDirectory, "analysis.txt")
            reportFile.writeText(report, Charsets.UTF_8)
            File(outputDirectory, "boot-entry.txt").writeText(
                bootEntry?.path ?: "",
                Charsets.UTF_8
            )
            if (systemCnf != null) {
                File(outputDirectory, "system-cnf.txt").writeText(cnfText, Charsets.UTF_8)
            }
            val bootSummary = when {
                bootPath != null && bootEntry != null -> " · boot ELF: ${bootEntry.name}"
                bootPath != null -> " · boot target not found"
                else -> ""
            }
            return "ISO 9660 scan complete: ${allFiles.size} files, ${allDirectories.size} directories. Extracted $extractedCount files ($skippedCount skipped)$bootSummary. Report: ${reportFile.relativeTo(File(outputDirectory.parentFile, "output")).path}"
        }
    }

    private fun detectLayout(raf: RandomAccessFile, source: ImageSource? = null): Layout? {
        val base = source?.baseOffset ?: 0L
        val forced = if (source?.sectorSize != null && source.userDataOffset != null) {
            listOf(Layout(source.sectorSize, source.userDataOffset, source.description, base))
        } else {
            listOf(
                Layout(2048, 0, "2048-byte sectors (plain ISO)", base),
                Layout(2352, 16, "2352-byte raw sectors (Mode 1, 16-byte header)", base),
                Layout(2352, 24, "2352-byte raw sectors (Mode 2 Form 1, 24-byte header)", base)
            )
        }
        for (candidate in forced) {
            val position = candidate.offset(16)
            if (position + 7 > raf.length()) continue
            val bytes = readAt(raf, position, 7)
            if (bytes[1] == 'C'.code.toByte() &&
                bytes[2] == 'D'.code.toByte() &&
                bytes[3] == '0'.code.toByte() &&
                bytes[4] == '0'.code.toByte() &&
                bytes[5] == '1'.code.toByte()
            ) return candidate
        }
        return null
    }

    private fun resolveImageSource(input: File): ImageSource? {
        if (!input.extension.equals("cue", true)) return ImageSource(input)
        if (!input.isFile) return null
        val lines = runCatching { input.readLines(Charsets.ISO_8859_1) }.getOrNull() ?: return null
        var activeFile: File? = null
        var sectorSize: Int? = null
        var userDataOffset: Int? = null
        var trackDescription = "CUE data track"

        for (line in lines) {
            val fileMatch = Regex("""(?i)^\s*FILE\s+"([^"]+)"\s+\w+\s*$""").matchEntire(line)
            if (fileMatch != null) {
                val relative = fileMatch.groupValues[1].replace('\\', File.separatorChar)
                activeFile = File(input.parentFile, relative).canonicalFile
                sectorSize = null
                userDataOffset = null
                continue
            }
            val trackMatch = Regex("""(?i)^\s*TRACK\s+\d+\s+(MODE1/2048|MODE1/2352|MODE2/2352)\s*$""")
                .matchEntire(line)
            if (trackMatch != null) {
                when (trackMatch.groupValues[1].uppercase(Locale.ROOT)) {
                    "MODE1/2048" -> {
                        sectorSize = 2048
                        userDataOffset = 0
                        trackDescription = "CUE MODE1/2048 data track"
                    }
                    "MODE1/2352" -> {
                        sectorSize = 2352
                        userDataOffset = 16
                        trackDescription = "CUE MODE1/2352 data track"
                    }
                    "MODE2/2352" -> {
                        sectorSize = 2352
                        userDataOffset = 24
                        trackDescription = "CUE MODE2/2352 Form 1 data track"
                    }
                }
                continue
            }
            val indexMatch = Regex("""(?i)^\s*INDEX\s+01\s+(\d+):(\d+):(\d+)\s*$""").matchEntire(line)
            if (indexMatch != null && activeFile != null &&
                sectorSize != null && userDataOffset != null
            ) {
                val minutes = indexMatch.groupValues[1].toLongOrNull() ?: continue
                val seconds = indexMatch.groupValues[2].toLongOrNull() ?: continue
                val frames = indexMatch.groupValues[3].toLongOrNull() ?: continue
                if (seconds >= 60 || frames >= 75) continue
                val startFrame = (minutes * 60L + seconds) * 75L + frames
                val baseOffset = startFrame * sectorSize.toLong()
                return ImageSource(
                    activeFile, sectorSize, userDataOffset, baseOffset, trackDescription
                )
            }
        }
        return null
    }

    private fun findPrimaryDescriptor(raf: RandomAccessFile, layout: Layout): ByteArray? {
        for (lba in 16L..63L) {
            val offset = layout.offset(lba)
            if (offset + BLOCK_SIZE > raf.length()) break
            val block = readAt(raf, offset, BLOCK_SIZE)
            if (block[1] != 'C'.code.toByte() || block[2] != 'D'.code.toByte() ||
                block[3] != '0'.code.toByte() || block[4] != '0'.code.toByte() ||
                block[5] != '1'.code.toByte()
            ) break
            if ((block[0].toInt() and 0xff) == 1) return block
            if ((block[0].toInt() and 0xff) == 255) break
        }
        return null
    }

    private fun readDirectory(
        raf: RandomAccessFile,
        layout: Layout,
        directory: Entry,
        parentPath: String
    ): List<Entry> {
        val results = mutableListOf<Entry>()
        var pending: Entry? = null
        for (extent in directory.extents) {
            if (!extentFits(raf, layout, extent)) continue
            var consumed = 0L
            while (consumed < extent.size) {
                val amount = minOf(BLOCK_SIZE.toLong(), extent.size - consumed).toInt()
                val bytes = readLogicalRange(raf, layout, extent, consumed, amount)
                var cursor = 0
                while (cursor < bytes.size) {
                    val recordLength = bytes[cursor].toInt() and 0xff
                    if (recordLength == 0) break
                    if (recordLength < 34 || cursor + recordLength > bytes.size) break
                    val record = parseRecord(bytes, cursor, recordLength)
                    cursor += recordLength
                    if (record == null || record.name.isBlank() ||
                        record.name == "." || record.name == ".."
                    ) continue

                    val cleanName = cleanName(record.name)
                    if (cleanName.isBlank()) continue
                    val path = if (parentPath.isBlank()) cleanName else "$parentPath/$cleanName"
                    val current = pending
                    if (current != null && current.path.equals(path, ignoreCase = true)) {
                        current.extents.addAll(record.extents)
                        current.size += record.size
                        if ((record.flags and 0x80) == 0) {
                            results.add(current)
                            pending = null
                        }
                    } else {
                        if (current != null) results.add(current)
                        val next = Entry(
                            cleanName, path, record.isDirectory,
                            record.extents.toMutableList(), record.size, record.flags
                        )
                        if ((record.flags and 0x80) != 0) pending = next
                        else results.add(next)
                    }
                }
                consumed += amount.toLong()
            }
        }
        pending?.let { results.add(it) }
        return results
    }

    private data class ParsedRecord(
        val name: String,
        val isDirectory: Boolean,
        val extents: List<Extent>,
        val size: Long,
        val flags: Int
    )

    private fun parseRecord(bytes: ByteArray, start: Int, length: Int): ParsedRecord? {
        if (start < 0 || length < 34 || start + length > bytes.size) return null
        val nameLength = bytes[start + 32].toInt() and 0xff
        if (33 + nameLength > length) return null
        val identifier = bytes.copyOfRange(start + 33, start + 33 + nameLength)
        if (identifier.size == 1 && (identifier[0].toInt() == 0 || identifier[0].toInt() == 1)) {
            return ParsedRecord(if (identifier[0].toInt() == 0) "." else "..", true, emptyList(), 0, 2)
        }
        val name = identifier.toString(Charsets.ISO_8859_1).trim()
        val lba = u32le(bytes, start + 2)
        val size = u32le(bytes, start + 10)
        val flags = bytes[start + 25].toInt() and 0xff
        return ParsedRecord(name, (flags and 0x02) != 0, listOf(Extent(lba, size)), size, flags)
    }

    private fun cleanName(raw: String): String {
        var value = raw.trim().trimEnd('.')
        value = value.replace(Regex(";[0-9]+$"), "")
        value = value.replace('/', '_').replace('\\', '_')
        return value.filter { it.code >= 32 && it != ':' && it != '\u0000' }
    }

    private fun cleanBootPath(raw: String): String {
        var value = raw.substringAfter(':', raw).trim().trim('"', '\'')
        value = value.replace('\\', '/').trimStart('/')
        value = value.substringBefore(';').trimEnd('.')
        return value.split('/').filter { it.isNotBlank() && it != "." && it != ".." }
            .joinToString("/")
    }

    private fun extentFits(raf: RandomAccessFile, layout: Layout, extent: Extent): Boolean {
        if (extent.lba < 0 || extent.size < 0) return false
        return runCatching {
            if (extent.size == 0L) return@runCatching layout.offset(extent.lba) <= raf.length()
            val blockCount = (extent.size + BLOCK_SIZE - 1L) / BLOCK_SIZE
            val bytesInLastBlock = extent.size - (blockCount - 1L) * BLOCK_SIZE
            val lastBlockStart = layout.offset(extent.lba + blockCount - 1L)
            val end = lastBlockStart + bytesInLastBlock
            end >= lastBlockStart && end <= raf.length()
        }.getOrDefault(false)
    }

    /** Reads a byte range from ISO logical file data while skipping raw-sector headers. */
    private fun readLogicalRange(
        raf: RandomAccessFile,
        layout: Layout,
        extent: Extent,
        logicalOffset: Long,
        length: Int
    ): ByteArray {
        require(logicalOffset >= 0 && length >= 0 &&
            logicalOffset <= extent.size && length.toLong() <= extent.size - logicalOffset
        ) { "Logical ISO read is outside the file extent." }
        val result = ByteArray(length)
        var written = 0
        while (written < length) {
            val logicalPosition = logicalOffset + written.toLong()
            val blockIndex = logicalPosition / BLOCK_SIZE
            val inBlock = (logicalPosition % BLOCK_SIZE).toInt()
            val amount = minOf(length - written, BLOCK_SIZE - inBlock)
            val physicalOffset = layout.offset(extent.lba + blockIndex) + inBlock
            readAt(raf, physicalOffset, amount).copyInto(result, written)
            written += amount
        }
        return result
    }

    /** Copies one ISO extent in logical 2048-byte chunks, honoring 2352-byte raw-sector stride. */
    private fun copyLogicalExtent(
        raf: RandomAccessFile,
        layout: Layout,
        extent: Extent,
        output: java.io.OutputStream,
        buffer: ByteArray,
        onBytesCopied: (Int) -> Unit
    ) {
        var copied = 0L
        while (copied < extent.size) {
            val blockIndex = copied / BLOCK_SIZE
            val inBlock = (copied % BLOCK_SIZE).toInt()
            val amount = minOf(
                (extent.size - copied).coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                BLOCK_SIZE - inBlock
            )
            raf.seek(layout.offset(extent.lba + blockIndex) + inBlock)
            raf.readFully(buffer, 0, amount)
            output.write(buffer, 0, amount)
            copied += amount.toLong()
            onBytesCopied(amount)
        }
    }

    private fun readEntryPrefix(
        raf: RandomAccessFile,
        layout: Layout,
        entry: Entry,
        limit: Int
    ): ByteArray {
        val size = minOf(entry.size, limit.toLong()).toInt()
        val result = ByteArray(size)
        var written = 0
        for (extent in entry.extents) {
            if (written >= size || !extentFits(raf, layout, extent)) break
            val amount = minOf((size - written).toLong(), extent.size).toInt()
            val data = readLogicalRange(raf, layout, extent, 0L, amount)
            data.copyInto(result, written)
            written += amount
        }
        return if (written == result.size) result else result.copyOf(written)
    }

    private fun readAt(raf: RandomAccessFile, offset: Long, length: Int): ByteArray {
        require(offset >= 0 && length >= 0 && offset <= raf.length() &&
            length.toLong() <= raf.length() - offset
        ) { "Read would exceed the image bounds." }
        val bytes = ByteArray(length)
        raf.seek(offset)
        raf.readFully(bytes)
        return bytes
    }

    private fun ascii(bytes: ByteArray, offset: Int, length: Int): String =
        bytes.copyOfRange(offset, offset + length).toString(Charsets.US_ASCII)
            .replace("\u0000", "").trim()

    private fun u16le(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 0xff) or ((bytes[offset + 1].toInt() and 0xff) shl 8)

    private fun u32le(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xff) or
            ((bytes[offset + 1].toLong() and 0xff) shl 8) or
            ((bytes[offset + 2].toLong() and 0xff) shl 16) or
            ((bytes[offset + 3].toLong() and 0xff) shl 24)
}
