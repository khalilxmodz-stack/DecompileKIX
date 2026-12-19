package com.kix.decompile

import java.io.File
import java.io.RandomAccessFile
import java.nio.charset.Charset
import java.util.Locale
import java.util.zip.CRC32

/**
 * Bounded-memory ELF metadata analyzer for ELF32/ELF64, little- and big-endian.
 * Includes PS2-oriented CRCs and string references inspired by console-skill's elf.py.
 * It does not pretend to reconstruct C/C++ source or disassemble instructions.
 */
object ElfAnalyzer {
    private const val MAX_SECTIONS = 20000
    private const val MAX_SEGMENTS = 10000
    private const val MAX_SYMBOLS = 100000
    private const val MAX_STRING_TABLE = 16 * 1024 * 1024
    private const val MAX_REPORT_SYMBOLS = 300
    private const val BUFFER_SIZE = 64 * 1024

    private data class Section(
        val index: Int,
        val nameOffset: Long,
        val type: Long,
        val flags: Long,
        val address: Long,
        val offset: Long,
        val size: Long,
        val link: Long,
        val info: Long,
        val entrySize: Long,
        var name: String = ""
    )

    private data class Segment(
        val index: Int,
        val type: Long,
        val flags: Long,
        val offset: Long,
        val virtualAddress: Long,
        val physicalAddress: Long,
        val fileSize: Long,
        val memorySize: Long,
        val alignment: Long
    )

    private data class Symbol(
        val name: String,
        val value: Long,
        val size: Long,
        val binding: Int,
        val type: Int,
        val sectionIndex: Int
    )

    fun supports(file: File): Boolean {
        if (!file.isFile || file.length() < 16) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val magic = readAt(raf, 0, 4)
                magic.contentEquals(byteArrayOf(0x7f, 0x45, 0x4c, 0x46))
            }
        }.getOrDefault(false)
    }

    fun supportsDisassembly(file: File): Boolean {
        if (!file.isFile || file.length() < 52) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val ident = readAt(raf, 0, 20)
                val validMagic = ident[0] == 0x7f.toByte() &&
                    ident[1] == 'E'.code.toByte() &&
                    ident[2] == 'L'.code.toByte() &&
                    ident[3] == 'F'.code.toByte()
                val encoding = ident[5].toInt() and 0xff
                if (!validMagic || encoding !in 1..2) return@use false
                u16(ident, 18, encoding == 1) == 8 // EM_MIPS
            }
        }.getOrDefault(false)
    }

    fun analyze(input: File, outputDirectory: File): String {
        require(input.isFile) { "The imported ELF file is missing." }
        RandomAccessFile(input, "r").use { raf ->
            require(raf.length() >= 16) { "File is too short to contain an ELF header." }
            val ident = readAt(raf, 0, 16)
            require(ident[0] == 0x7f.toByte() && ident[1] == 'E'.code.toByte() &&
                ident[2] == 'L'.code.toByte() && ident[3] == 'F'.code.toByte()
            ) { "This file does not have the ELF magic signature." }

            val elfClass = ident[4].toInt() and 0xff
            val dataEncoding = ident[5].toInt() and 0xff
            require(elfClass == 1 || elfClass == 2) { "Unsupported ELF class: $elfClass." }
            require(dataEncoding == 1 || dataEncoding == 2) { "Unsupported ELF byte order: $dataEncoding." }
            val is64 = elfClass == 2
            val littleEndian = dataEncoding == 1
            val headerSize = if (is64) 64 else 52
            require(raf.length() >= headerSize) { "Truncated ELF header." }
            val header = readAt(raf, 0, headerSize)

            val type = u16(header, 16, littleEndian)
            val machine = u16(header, 18, littleEndian)
            val version = u32(header, 20, littleEndian)
            val entry = if (is64) u64(header, 24, littleEndian) else u32(header, 24, littleEndian)
            val programOffset = if (is64) u64(header, 32, littleEndian) else u32(header, 28, littleEndian)
            val sectionOffset = if (is64) u64(header, 40, littleEndian) else u32(header, 32, littleEndian)
            val flags = if (is64) u32(header, 48, littleEndian) else u32(header, 36, littleEndian)
            val programEntrySize = u16(header, if (is64) 54 else 42, littleEndian)
            var programCount = u16(header, if (is64) 56 else 44, littleEndian)
            val sectionEntrySize = u16(header, if (is64) 58 else 46, littleEndian)
            var sectionCount = u16(header, if (is64) 60 else 48, littleEndian)
            var sectionNameIndex = u16(header, if (is64) 62 else 50, littleEndian)

            val warnings = mutableListOf<String>()
            val minSectionSize = if (is64) 64 else 40
            val minProgramSize = if (is64) 56 else 32
            var sectionZero: Section? = null
            if (sectionOffset > 0 && sectionEntrySize >= minSectionSize &&
                validRange(raf.length(), sectionOffset, sectionEntrySize.toLong())
            ) {
                sectionZero = parseSection(
                    readAt(raf, sectionOffset, minSectionSize), 0, is64, littleEndian
                )
            }
            if (sectionCount == 0 && sectionZero != null) {
                sectionCount = sectionZero.size.coerceAtMost(MAX_SECTIONS.toLong()).toInt()
            }
            if (sectionNameIndex == 0xffff && sectionZero != null) {
                sectionNameIndex = sectionZero.link.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            }
            if (programCount == 0xffff && sectionZero != null) {
                programCount = sectionZero.info.coerceAtMost(MAX_SEGMENTS.toLong()).toInt()
            }

            val segments = mutableListOf<Segment>()
            if (programCount > MAX_SEGMENTS) {
                warnings.add("Program-header count was capped at $MAX_SEGMENTS.")
                programCount = MAX_SEGMENTS
            }
            if (programCount > 0) {
                if (programEntrySize < minProgramSize ||
                    !validTable(raf.length(), programOffset, programEntrySize, programCount)
                ) {
                    warnings.add("Program header table is invalid or truncated; segments were ignored.")
                } else {
                    for (index in 0 until programCount) {
                        val offset = programOffset + index.toLong() * programEntrySize
                        val raw = readAt(raf, offset, minProgramSize)
                        val segment = parseSegment(raw, index, is64, littleEndian)
                        if (segment.fileSize > 0 && !validRange(raf.length(), segment.offset, segment.fileSize)) {
                            warnings.add("Segment $index extends beyond end of file.")
                        }
                        segments.add(segment)
                    }
                }
            }

            val sections = mutableListOf<Section>()
            if (sectionCount > MAX_SECTIONS) {
                warnings.add("Section-header count was capped at $MAX_SECTIONS.")
                sectionCount = MAX_SECTIONS
            }
            if (sectionCount > 0) {
                if (sectionEntrySize < minSectionSize ||
                    !validTable(raf.length(), sectionOffset, sectionEntrySize, sectionCount)
                ) {
                    warnings.add("Section header table is invalid or truncated; sections were ignored.")
                } else {
                    for (index in 0 until sectionCount) {
                        val offset = sectionOffset + index.toLong() * sectionEntrySize
                        sections.add(parseSection(readAt(raf, offset, minSectionSize), index, is64, littleEndian))
                    }
                }
            }

            val sectionNames = sections.getOrNull(sectionNameIndex)?.let {
                readStringTable(raf, it)
            }
            if (sectionNames != null) {
                sections.forEach { it.name = stringAt(sectionNames, it.nameOffset) }
            }

            val symbols = mutableListOf<Symbol>()
            var symbolTableFound = false
            var dwarfFound = false
            for (section in sections) {
                if (section.name.startsWith(".debug_") || section.name == ".debug_info") dwarfFound = true
                if (section.type != 2L && section.type != 11L) continue // SHT_SYMTAB / SHT_DYNSYM
                symbolTableFound = true
                val strings = sections.getOrNull(section.link.toInt().coerceAtLeast(0))?.let {
                    readStringTable(raf, it)
                } ?: ByteArray(0)
                val entrySize = section.entrySize.takeIf { it >= if (is64) 24 else 16 } ?: if (is64) 24L else 16L
                if (!validRange(raf.length(), section.offset, section.size)) {
                    warnings.add("Symbol table ${section.name.ifBlank { section.index.toString() }} is truncated.")
                    continue
                }
                val total = (section.size / entrySize).coerceAtMost(MAX_SYMBOLS.toLong()).toInt()
                for (index in 0 until total) {
                    val offset = section.offset + index.toLong() * entrySize
                    val raw = readAt(raf, offset, if (is64) 24 else 16)
                    val symbol = parseSymbol(raw, is64, littleEndian, strings)
                    if (symbol.name.isNotBlank() && symbols.size < MAX_SYMBOLS) symbols.add(symbol)
                }
            }

            val crcInfo = calculateCrcs(raf)
            val references = scanReferences(raf)
            val ps2Serial = Regex("([A-Z]{4})[_-]?(\\d{3})\\.(\\d{2})", RegexOption.IGNORE_CASE)
                .find(input.name)?.value?.uppercase(Locale.ROOT)
            val isIrx = type == 0xff80 || input.extension.equals("IRX", true)

            val report = buildString {
                appendLine("DecompileKIX · ELF ANALYSIS")
                appendLine("===========================")
                appendLine("Input: ${input.name}")
                appendLine("File size: ${input.length()} bytes")
                appendLine("Class: ${if (is64) "ELF64" else "ELF32"}")
                appendLine("Byte order: ${if (littleEndian) "Little-endian" else "Big-endian"}")
                appendLine("Type: ${typeName(type)} ($type)")
                appendLine("Machine: ${machineName(machine)} ($machine)")
                appendLine("ELF version: $version")
                appendLine("Entry point: 0x${hex(entry, if (is64) 16 else 8)}")
                appendLine("Flags: 0x${hex(flags, 8)}")
                appendLine("PS2 IRX module: ${if (isIrx) "YES (relocatable IOP module)" else "No"}")
                ps2Serial?.let { appendLine("Disc serial in filename: $it") }
                appendLine()
                appendLine("PROGRAM SEGMENTS")
                appendLine("Count: ${segments.size}")
                if (segments.isEmpty()) appendLine("No program segments were found.")
                segments.forEach { segment ->
                    appendLine(
                        "#${segment.index} ${programType(segment.type)} flags=${segmentFlags(segment.flags)} " +
                            "offset=0x${hex(segment.offset)} vaddr=0x${hex(segment.virtualAddress)} " +
                            "filesz=${segment.fileSize} memsz=${segment.memorySize} align=${segment.alignment}"
                    )
                }
                appendLine()
                appendLine("SECTIONS")
                appendLine("Count: ${sections.size}")
                if (sections.isEmpty()) appendLine("No section headers (possibly stripped or section table removed).")
                sections.forEach { section ->
                    appendLine(
                        "#${section.index} ${section.name.ifBlank { "(unnamed)" }} " +
                            "type=${sectionType(section.type)} addr=0x${hex(section.address)} " +
                            "offset=0x${hex(section.offset)} size=${section.size} flags=0x${hex(section.flags)}"
                    )
                }
                appendLine()
                appendLine("SYMBOLS")
                appendLine("Symbol table present: $symbolTableFound")
                appendLine("Named symbols parsed: ${symbols.size}")
                appendLine("Debug sections: $dwarfFound")
                symbols.take(MAX_REPORT_SYMBOLS).forEach { symbol ->
                    appendLine(
                        "0x${hex(symbol.value)}  size=${symbol.size}  " +
                            "${symbolBinding(symbol.binding)}/${symbolType(symbol.type)}  ${symbol.name}"
                    )
                }
                if (symbols.size > MAX_REPORT_SYMBOLS) appendLine("... ${symbols.size - MAX_REPORT_SYMBOLS} more named symbols in the parser limit.")
                appendLine()
                appendLine("CHECKSUMS")
                appendLine("CRC-32: 0x${crcInfo.first}")
                appendLine("PCSX2-style CRC (XOR of little-endian 32-bit words): 0x${crcInfo.second}")
                appendLine("PCSX2 pnach name: ${crcInfo.second}.pnach")
                appendLine()
                appendLine("CONSOLE / MODULE REFERENCES")
                if (references.isEmpty()) appendLine("No IRX or console-path strings found.")
                references.forEach { appendLine("- $it") }
                appendLine()
                appendLine("INTERPRETATION")
                appendLine("This report describes ELF metadata, load segments, sections, symbols, CRCs and embedded strings.")
                appendLine("It does not convert machine code into original C/C++ source and does not yet provide instruction disassembly.")
                if (warnings.isNotEmpty()) {
                    appendLine()
                    appendLine("WARNINGS")
                    warnings.forEach { appendLine("- $it") }
                }
            }

            if (!outputDirectory.exists()) outputDirectory.mkdirs()
            File(outputDirectory, "analysis.txt").writeText(report, Charsets.UTF_8)
            File(outputDirectory, "segments.txt").writeText(
                segments.joinToString("\n") { "PT ${it.index}: ${programType(it.type)} vaddr=0x${hex(it.virtualAddress)} offset=0x${hex(it.offset)} filesz=${it.fileSize} memsz=${it.memorySize} flags=${segmentFlags(it.flags)}" },
                Charsets.UTF_8
            )
            File(outputDirectory, "sections.txt").writeText(
                sections.joinToString("\n") { "#${it.index} ${it.name} type=${sectionType(it.type)} addr=0x${hex(it.address)} offset=0x${hex(it.offset)} size=${it.size}" },
                Charsets.UTF_8
            )
            File(outputDirectory, "symbols.txt").writeText(
                symbols.joinToString("\n") { "0x${hex(it.value)} size=${it.size} ${symbolBinding(it.binding)}/${symbolType(it.type)} ${it.name}" },
                Charsets.UTF_8
            )
            File(outputDirectory, "references.txt").writeText(references.joinToString("\n"), Charsets.UTF_8)

            return "ELF analysis complete: ${if (is64) "ELF64" else "ELF32"} · ${machineName(machine)} · ${segments.size} segments · ${sections.size} sections · ${symbols.size} named symbols. CRC-32 0x${crcInfo.first}. Report saved to output/elf/analysis.txt."
        }
    }


    private data class DisassemblyRange(
        val name: String,
        val fileOffset: Long,
        val virtualAddress: Long,
        val size: Long
    )

    /**
     * Disassemble executable ELF load segments (or SHF_EXECINSTR sections when
     * program headers are absent). Data is read in bounded chunks and written
     * incrementally so large game executables do not need to fit in memory.
     */
    fun disassembleExecutable(input: File, outputDirectory: File): String {
        require(input.isFile) { "The imported ELF file is missing." }
        check(NativeCapstone.isAvailable) {
            "Capstone native engine is not available for this device ABI."
        }

        RandomAccessFile(input, "r").use { raf ->
            require(raf.length() >= 52) { "File is too short to contain an ELF header." }
            val ident = readAt(raf, 0, 16)
            require(
                ident[0] == 0x7f.toByte() &&
                    ident[1] == 'E'.code.toByte() &&
                    ident[2] == 'L'.code.toByte() &&
                    ident[3] == 'F'.code.toByte()
            ) { "This file does not have the ELF magic signature." }

            val elfClass = ident[4].toInt() and 0xff
            val encoding = ident[5].toInt() and 0xff
            require(elfClass == 1 || elfClass == 2) { "Unsupported ELF class: $elfClass." }
            require(encoding == 1 || encoding == 2) { "Unsupported ELF byte order: $encoding." }
            val is64 = elfClass == 2
            val littleEndian = encoding == 1
            val headerSize = if (is64) 64 else 52
            require(raf.length() >= headerSize) { "Truncated ELF header." }
            val header = readAt(raf, 0, headerSize)
            val machine = u16(header, 18, littleEndian)
            val programOffset = if (is64) u64(header, 32, littleEndian) else u32(header, 28, littleEndian)
            val sectionOffset = if (is64) u64(header, 40, littleEndian) else u32(header, 32, littleEndian)
            val entryPoint = if (is64) u64(header, 24, littleEndian) else u32(header, 24, littleEndian)
            val programEntrySize = u16(header, if (is64) 54 else 42, littleEndian)
            val programCount = u16(header, if (is64) 56 else 44, littleEndian)
            val sectionEntrySize = u16(header, if (is64) 58 else 46, littleEndian)
            val sectionCount = u16(header, if (is64) 60 else 48, littleEndian)
            val minimumProgramSize = if (is64) 56 else 32
            val minimumSectionSize = if (is64) 64 else 40

            // The compact native build enables only Capstone MIPS.
            // This is the intended backend for PlayStation 2 ELF executables.
            require(machine == 8) {
                "This APK bundles the MIPS Capstone backend only. ELF metadata analysis remains available for other architectures."
            }
            val architecture = 3 // CS_ARCH_MIPS
            val architectureName = "MIPS III · PlayStation 2 / Emotion Engine"
            val baseMode = 1 shl 11 // CS_MODE_MIPS3 in Capstone 6
            val endianMode = if (littleEndian) 0 else (1 shl 31)
            val mode = baseMode or endianMode

            val ranges = mutableListOf<DisassemblyRange>()
            if (programCount > 0 && programEntrySize >= minimumProgramSize &&
                validTable(raf.length(), programOffset, programEntrySize, programCount)
            ) {
                for (index in 0 until minOf(programCount, MAX_SEGMENTS)) {
                    val offset = programOffset + index.toLong() * programEntrySize
                    val raw = readAt(raf, offset, minimumProgramSize)
                    val segment = parseSegment(raw, index, is64, littleEndian)
                    if (segment.type == 1L && (segment.flags and 1L) != 0L &&
                        segment.fileSize > 0 &&
                        validRange(raf.length(), segment.offset, segment.fileSize)
                    ) {
                        ranges.add(
                            DisassemblyRange(
                                "PT_LOAD#$index",
                                segment.offset,
                                segment.virtualAddress,
                                segment.fileSize
                            )
                        )
                    }
                }
            }

            if (ranges.isEmpty() && sectionCount > 0 &&
                sectionEntrySize >= minimumSectionSize &&
                validTable(raf.length(), sectionOffset, sectionEntrySize, sectionCount)
            ) {
                for (index in 0 until minOf(sectionCount, MAX_SECTIONS)) {
                    val offset = sectionOffset + index.toLong() * sectionEntrySize
                    val section = parseSection(
                        readAt(raf, offset, minimumSectionSize), index, is64, littleEndian
                    )
                    if ((section.flags and 4L) != 0L && section.type != 8L &&
                        section.size > 0 &&
                        validRange(raf.length(), section.offset, section.size)
                    ) {
                        ranges.add(
                            DisassemblyRange(
                                section.name.ifBlank { "EXEC_SECTION#$index" },
                                section.offset,
                                section.address,
                                section.size
                            )
                        )
                    }
                }
            }

            require(ranges.isNotEmpty()) {
                "No executable PT_LOAD segment or SHF_EXECINSTR section was found in this ELF."
            }
            if (!outputDirectory.exists() && !outputDirectory.mkdirs()) {
                throw IllegalStateException("Could not create the ELF output directory.")
            }

            val assemblyFile = File(outputDirectory, "disassembly.asm")
            val summaryFile = File(outputDirectory, "disassembly-summary.txt")
            val maximumBytes = 16L * 1024L * 1024L
            val chunkSize = 64 * 1024
            var totalBytes = 0L
            var instructionRows = 0L
            var rawRows = 0L
            var r5900Rows = 0L
            var capstoneRows = 0L
            var mmiRows = 0L
            var vuMacroRows = 0L
            var wasLimited = false

            assemblyFile.bufferedWriter(Charsets.UTF_8).use { writer ->
                writer.appendLine("; DecompileKIX · Capstone Assembly Listing")
                writer.appendLine("; Capstone ${NativeCapstone.version()}")
                writer.appendLine("; Input: ${input.name}")
                writer.appendLine("; Architecture: $architectureName")
                writer.appendLine("; ELF class: ${if (is64) "ELF64" else "ELF32"}")
                writer.appendLine("; Byte order: ${if (littleEndian) "Little-endian" else "Big-endian"}")
                writer.appendLine("; Entry point: 0x${hex(entryPoint, if (is64) 16 else 8)}")
                if (machine == 8) {
                    writer.appendLine("; PS2 note: MIPS III baseline selected for R5900-era ELF files.")
                    writer.appendLine("; R5900-specific MMI and COP2/VU encodings not decoded by Capstone are retained as .word.")
                }
                writer.appendLine("; Unknown/data bytes are preserved; no input bytes are modified.")
                writer.appendLine()

                for (range in ranges) {
                    if (totalBytes >= maximumBytes) {
                        wasLimited = true
                        break
                    }
                    writer.appendLine()
                    writer.appendLine("; ===== ${range.name} | file+0x${hex(range.fileOffset)} | VA 0x${hex(range.virtualAddress)} | ${range.size} bytes =====")

                    var segmentOffset = 0L
                    while (segmentOffset < range.size && totalBytes < maximumBytes) {
                        var amount = minOf(
                            chunkSize.toLong(),
                            range.size - segmentOffset,
                            maximumBytes - totalBytes
                        ).toInt()
                        if (machine == 8 && amount > 4 && segmentOffset + amount < range.size) {
                            amount -= amount % 4
                        }
                        if (amount <= 0) break

                        val block = readAt(raf, range.fileOffset + segmentOffset, amount)
                        val blockAddress = range.virtualAddress + segmentOffset
                        val decoded = NativeCapstone.disassemble(
                            bytes = block,
                            address = blockAddress,
                            architecture = architecture,
                            mode = mode,
                            maxInstructions = 70000
                        )
                        data class CapstoneLine(
                            val bytes: String,
                            val mnemonic: String,
                            val operands: String,
                            val instruction: Boolean
                        )
                        val capstoneByAddress = HashMap<Long, CapstoneLine>()
                        for (line in decoded.lineSequence()) {
                            if (line.isBlank() || line.startsWith("#")) continue
                            val fields = line.split('\t', limit = 6)
                            if (fields.size < 6) continue
                            val address = runCatching {
                                java.lang.Long.parseUnsignedLong(fields[0].removePrefix("0x"), 16)
                            }.getOrNull() ?: continue
                            capstoneByAddress[address] = CapstoneLine(
                                fields[1], fields[2], fields[3], fields[4] == "INSN"
                            )
                        }

                        fun emitRow(address: Long, bytes: String, mnemonic: String, operands: String, instruction: Boolean, suffix: String = "") {
                            writer.append("0x")
                                .append(java.lang.Long.toHexString(address).uppercase(Locale.ROOT).padStart(16, '0'))
                                .append("  ")
                                .append(bytes.padEnd(24))
                                .append("  ")
                                .append(mnemonic.padEnd(10))
                                .append(' ')
                                .append(operands)
                            if (!instruction) writer.append(" ; DATA / unsupported")
                            if (suffix.isNotBlank()) writer.append(" ; ").append(suffix)
                            writer.newLine()
                            if (instruction) instructionRows++ else rawRows++
                        }

                        if (machine == 8) {
                            var cursor = 0
                            while (cursor + 4 <= block.size) {
                                val address = blockAddress + cursor
                                val word = u32(block, cursor, littleEndian).toInt()
                                val majorOpcode = word ushr 26
                                val cop2Rs = word ushr 21 and 31
                                val bytes = block.copyOfRange(cursor, cursor + 4).joinToString(" ") {
                                    String.format(Locale.ROOT, "%02X", it.toInt() and 0xff)
                                }
                                val ps2Text = R5900Decoder.decode(word, address)
                                val isPs2Extension = majorOpcode == 0x1C ||
                                    (majorOpcode == 0x12 && cop2Rs >= 0x10)
                                when {
                                    ps2Text != null -> {
                                        val mnemonic = ps2Text.substringBefore(' ').trim()
                                        val operands = ps2Text.substringAfter(' ', "").trim()
                                        emitRow(address, bytes, mnemonic, operands, true)
                                        r5900Rows++
                                        if (majorOpcode == 0x1C) mmiRows++
                                        if (majorOpcode == 0x12 && cop2Rs >= 0x10) vuMacroRows++
                                    }
                                    isPs2Extension -> {
                                        val raw = String.format(Locale.ROOT, "0x%08X", word.toLong() and 0xffffffffL)
                                        emitRow(address, bytes, ".word", raw, false, "unknown R5900/MMI/VU0 encoding")
                                    }
                                    else -> {
                                        val capstone = capstoneByAddress[address]
                                        if (capstone != null && capstone.instruction) {
                                            emitRow(address, bytes, capstone.mnemonic, capstone.operands, true)
                                            capstoneRows++
                                        } else {
                                            val raw = String.format(Locale.ROOT, "0x%08X", word.toLong() and 0xffffffffL)
                                            emitRow(address, bytes, ".word", raw, false)
                                        }
                                    }
                                }
                                cursor += 4
                            }
                            while (cursor < block.size) {
                                val address = blockAddress + cursor
                                val byteValue = block[cursor].toInt() and 0xff
                                val byteText = String.format(Locale.ROOT, "%02X", byteValue)
                                emitRow(
                                    address, byteText, ".byte",
                                    String.format(Locale.ROOT, "0x%02X", byteValue),
                                    false
                                )
                                cursor++
                            }
                        } else {
                            // Non-MIPS architecture fallback (kept for future backend expansion).
                            for ((address, line) in capstoneByAddress) {
                                emitRow(address, line.bytes, line.mnemonic, line.operands, line.instruction)
                            }
                        }

                        segmentOffset += amount.toLong()
                        totalBytes += amount.toLong()
                    }
                    if (segmentOffset < range.size) wasLimited = true
                }
                if (wasLimited) {
                    writer.appendLine()
                    writer.appendLine("; SAFETY LIMIT: listing stopped after $maximumBytes executable bytes.")
                }
            }

            val pseudoCFile = File(outputDirectory, "disassembly-pseudocode.c")
            val pseudoCCount = MipsPseudoCDecompiler.generate(
                assemblyFile, pseudoCFile, if (machine == 8 || is64) 64 else 32
            )

            val summary = buildString {
                appendLine("DecompileKIX · CAPSTONE DISASSEMBLY")
                appendLine("==================================")
                appendLine("Input: ${input.name}")
                appendLine("Engine: Capstone ${NativeCapstone.version()}")
                appendLine("Architecture: $architectureName")
                appendLine("Mode: PS2 Emotion Engine R5900 + Capstone MIPS III fallback")
                appendLine("Endianness: ${if (littleEndian) "Little-endian" else "Big-endian"}")
                appendLine("Entry point: 0x${hex(entryPoint, if (is64) 16 else 8)}")
                appendLine("Executable regions: ${ranges.size}")
                ranges.forEach {
                    appendLine("- ${it.name}: file offset 0x${hex(it.fileOffset)}, VA 0x${hex(it.virtualAddress)}, ${it.size} bytes")
                }
                appendLine("Disassembled bytes: $totalBytes")
                appendLine("Decoded instructions: $instructionRows")
                appendLine("R5900 decoder rows: $r5900Rows")
                appendLine("Capstone baseline fallback rows: $capstoneRows")
                appendLine("MMI-family rows: $mmiRows")
                appendLine("VU0 macro-mode rows: $vuMacroRows")
                appendLine("Raw/unknown data rows: $rawRows")
                appendLine("Safety limit reached: $wasLimited")
                appendLine("Assembly: ${assemblyFile.absolutePath}")
                appendLine("Pseudo-C: ${pseudoCFile.absolutePath} ($pseudoCCount translated rows)")
                if (machine == 8) {
                    appendLine()
                    appendLine("PS2 R5900 compatibility")
                    appendLine("- The PS2-specific R5900 decoder covers standard EE instructions, LQ/SQ, MMI/MMI0-3, HI1/LO1, COP0/COP1 and VU0 macro-mode encodings.")
                    appendLine("- Capstone handles remaining generic MIPS baseline instructions; undecoded PS2-specific words remain as .word.")
                    appendLine("- VU0 microprogram extraction and separate 64-bit VU microcode listings are not part of this ELF code pass.")
                }
            }
            summaryFile.writeText(summary, Charsets.UTF_8)
            return "MIPS/PS2 Assembly complete: $instructionRows instructions, $pseudoCCount pseudo-C rows. Saved to output/elf/."
        }
    }

    private fun parseSection(raw: ByteArray, index: Int, is64: Boolean, le: Boolean): Section {
        return if (is64) {
            Section(index, u32(raw, 0, le), u32(raw, 4, le), u64(raw, 8, le),
                u64(raw, 16, le), u64(raw, 24, le), u64(raw, 32, le),
                u32(raw, 40, le), u32(raw, 44, le), u64(raw, 56, le))
        } else {
            Section(index, u32(raw, 0, le), u32(raw, 4, le), u32(raw, 8, le),
                u32(raw, 12, le), u32(raw, 16, le), u32(raw, 20, le),
                u32(raw, 24, le), u32(raw, 28, le), u32(raw, 36, le))
        }
    }

    private fun parseSegment(raw: ByteArray, index: Int, is64: Boolean, le: Boolean): Segment {
        return if (is64) {
            Segment(index, u32(raw, 0, le), u32(raw, 4, le), u64(raw, 8, le),
                u64(raw, 16, le), u64(raw, 24, le), u64(raw, 32, le),
                u64(raw, 40, le), u64(raw, 48, le))
        } else {
            Segment(index, u32(raw, 0, le), u32(raw, 24, le), u32(raw, 4, le),
                u32(raw, 8, le), u32(raw, 12, le), u32(raw, 16, le),
                u32(raw, 20, le), u32(raw, 28, le))
        }
    }

    private fun parseSymbol(raw: ByteArray, is64: Boolean, le: Boolean, strings: ByteArray): Symbol {
        return if (is64) {
            val name = u32(raw, 0, le)
            val info = raw[4].toInt() and 0xff
            val section = u16(raw, 6, le)
            Symbol(stringAt(strings, name), u64(raw, 8, le), u64(raw, 16, le),
                info ushr 4, info and 0x0f, section)
        } else {
            val name = u32(raw, 0, le)
            val value = u32(raw, 4, le)
            val size = u32(raw, 8, le)
            val info = raw[12].toInt() and 0xff
            val section = u16(raw, 14, le)
            Symbol(stringAt(strings, name), value, size, info ushr 4, info and 0x0f, section)
        }
    }

    private fun readStringTable(raf: RandomAccessFile, section: Section): ByteArray {
        if (section.type != 3L || section.size <= 0 || section.size > MAX_STRING_TABLE ||
            !validRange(raf.length(), section.offset, section.size)
        ) return ByteArray(0)
        return readAt(raf, section.offset, section.size.toInt())
    }

    private fun stringAt(table: ByteArray, offset: Long): String {
        if (offset < 0 || offset >= table.size) return ""
        val start = offset.toInt()
        var end = start
        while (end < table.size && table[end] != 0.toByte() && end - start < 4096) end++
        return table.copyOfRange(start, end).toString(Charsets.UTF_8)
            .replace("\u0000", "").trim()
    }

    private fun calculateCrcs(raf: RandomAccessFile): Pair<String, String> {
        val crc = CRC32()
        val buffer = ByteArray(BUFFER_SIZE)
        var position = 0L
        var pendingWord = 0
        var pendingBytes = 0
        var xor = 0
        raf.seek(0)
        while (position < raf.length()) {
            val count = raf.read(buffer, 0, minOf(buffer.size.toLong(), raf.length() - position).toInt())
            if (count <= 0) break
            crc.update(buffer, 0, count)
            for (index in 0 until count) {
                pendingWord = pendingWord or ((buffer[index].toInt() and 0xff) shl (pendingBytes * 8))
                pendingBytes++
                if (pendingBytes == 4) {
                    xor = xor xor pendingWord
                    pendingWord = 0
                    pendingBytes = 0
                }
            }
            position += count.toLong()
        }
        return String.format(Locale.ROOT, "%08X", crc.value) to String.format(Locale.ROOT, "%08X", xor)
    }

    private fun scanReferences(raf: RandomAccessFile): List<String> {
        val found = LinkedHashSet<String>()
        val buffer = ByteArray(BUFFER_SIZE)
        val current = StringBuilder()
        var position = 0L
        fun inspect(value: String) {
            val lower = value.lowercase(Locale.ROOT)
            if (value.length >= 4 &&
                (lower.contains(".irx") || lower.startsWith("rom0:") ||
                    lower.startsWith("cdrom0:") || lower.contains("cdrom0:"))
            ) {
                if (found.size < 200) found.add(value.take(300))
            }
        }
        raf.seek(0)
        while (position < raf.length() && found.size < 200) {
            val count = raf.read(buffer, 0, minOf(buffer.size.toLong(), raf.length() - position).toInt())
            if (count <= 0) break
            for (index in 0 until count) {
                val value = buffer[index].toInt() and 0xff
                if (value in 32..126) {
                    if (current.length < 512) current.append(value.toChar())
                } else {
                    if (current.length >= 4) inspect(current.toString())
                    current.setLength(0)
                }
            }
            position += count.toLong()
        }
        if (current.length >= 4) inspect(current.toString())
        return found.toList()
    }

    private fun validRange(fileLength: Long, offset: Long, size: Long): Boolean =
        offset >= 0 && size >= 0 && offset <= fileLength && size <= fileLength - offset

    private fun validTable(fileLength: Long, offset: Long, entrySize: Int, count: Int): Boolean {
        if (offset < 0 || entrySize <= 0 || count < 0) return false
        val total = entrySize.toLong() * count.toLong()
        return validRange(fileLength, offset, total)
    }

    private fun readAt(raf: RandomAccessFile, offset: Long, length: Int): ByteArray {
        require(validRange(raf.length(), offset, length.toLong())) { "ELF table is outside file bounds." }
        val bytes = ByteArray(length)
        raf.seek(offset)
        raf.readFully(bytes)
        return bytes
    }

    private fun u16(bytes: ByteArray, offset: Int, le: Boolean): Int {
        val a = bytes[offset].toInt() and 0xff
        val b = bytes[offset + 1].toInt() and 0xff
        return if (le) a or (b shl 8) else (a shl 8) or b
    }

    private fun u32(bytes: ByteArray, offset: Int, le: Boolean): Long {
        var result = 0L
        if (le) {
            for (i in 3 downTo 0) result = (result shl 8) or (bytes[offset + i].toLong() and 0xff)
        } else {
            for (i in 0..3) result = (result shl 8) or (bytes[offset + i].toLong() and 0xff)
        }
        return result
    }

    private fun u64(bytes: ByteArray, offset: Int, le: Boolean): Long {
        var result = 0L
        if (le) {
            for (i in 7 downTo 0) result = (result shl 8) or (bytes[offset + i].toLong() and 0xff)
        } else {
            for (i in 0..7) result = (result shl 8) or (bytes[offset + i].toLong() and 0xff)
        }
        require(result >= 0) { "ELF contains a 64-bit value larger than this Android runtime can address." }
        return result
    }

    private fun hex(value: Long, width: Int = 0): String {
        val raw = java.lang.Long.toHexString(value).uppercase(Locale.ROOT)
        return if (width > raw.length) raw.padStart(width, '0') else raw
    }

    private fun typeName(type: Int): String = when (type) {
        0 -> "NONE"; 1 -> "REL (Relocatable)"; 2 -> "EXEC (Executable)"
        3 -> "DYN (Shared object / PIE)"; 4 -> "CORE"; 0xff80 -> "SCE IOP relocatable (IRX)"
        else -> "Unknown"
    }

    private fun machineName(machine: Int): String = when (machine) {
        3 -> "x86"; 8 -> "MIPS"; 20 -> "PowerPC"; 40 -> "ARM"; 62 -> "x86-64"
        183 -> "AArch64"; 243 -> "RISC-V"; 21 -> "PowerPC64"; 2 -> "SPARC"
        else -> "Unknown architecture"
    }

    private fun programType(type: Long): String = when (type) {
        0L -> "NULL"; 1L -> "LOAD"; 2L -> "DYNAMIC"; 3L -> "INTERP"
        4L -> "NOTE"; 5L -> "SHLIB"; 6L -> "PHDR"; 7L -> "TLS"
        else -> "TYPE_$type"
    }

    private fun sectionType(type: Long): String = when (type) {
        0L -> "NULL"; 1L -> "PROGBITS"; 2L -> "SYMTAB"; 3L -> "STRTAB"
        4L -> "RELA"; 5L -> "HASH"; 6L -> "DYNAMIC"; 7L -> "NOTE"
        8L -> "NOBITS"; 9L -> "REL"; 11L -> "DYNSYM"; 14L -> "INIT_ARRAY"
        15L -> "FINI_ARRAY"; 16L -> "PREINIT_ARRAY"; 17L -> "GROUP"; 18L -> "SYMTAB_SHNDX"
        else -> "TYPE_$type"
    }

    private fun segmentFlags(flags: Long): String =
        (if ((flags and 4L) != 0L) "R" else "-") +
            (if ((flags and 2L) != 0L) "W" else "-") +
            (if ((flags and 1L) != 0L) "X" else "-")

    private fun symbolBinding(binding: Int): String = when (binding) {
        0 -> "LOCAL"; 1 -> "GLOBAL"; 2 -> "WEAK"; else -> "BIND_$binding"
    }

    private fun symbolType(type: Int): String = when (type) {
        0 -> "NOTYPE"; 1 -> "OBJECT"; 2 -> "FUNC"; 3 -> "SECTION"; 4 -> "FILE"
        6 -> "TLS"; else -> "TYPE_$type"
    }
}
