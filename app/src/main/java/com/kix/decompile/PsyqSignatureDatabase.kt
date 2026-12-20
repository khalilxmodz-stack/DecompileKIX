package com.kix.decompile

import org.json.JSONArray
import java.io.File
import java.util.Locale

/**
 * Optional matcher for the public PsyQ JSON signature format:
 * { name, sig: "AA BB ?? ...", labels: [{ name, offset }] }.
 *
 * The application does not bundle proprietary Sony SDK binaries or an unlicensed
 * third-party signature pack. Users can place a licensed/authorized JSON pack in
 * <project>/input/psyq-signatures. Relocation bytes are supported through ??.
 */
internal object PsyqSignatureDatabase {
    private const val MAX_SIGNATURE_FILES = 400
    private const val MAX_SIGNATURES = 30_000
    private const val MAX_FILE_BYTES = 8 * 1024 * 1024

    data class ScanResult(
        val symbols: Map<Long, String>,
        val functionEntries: Map<Long, String>,
        val patternCount: Int,
        val matches: Int,
        val sourceFiles: Int
    )

    private data class Label(val name: String, val offset: Int)

    private data class Pattern(
        val objectName: String,
        val functionName: String,
        val signature: IntArray,
        val anchorOffset: Int,
        val anchorKey: Long,
        val labels: List<Label>
    )

    fun scan(
        image: ByteArray,
        loadAddress: Long,
        roots: List<File>
    ): ScanResult {
        val patterns = mutableListOf<Pattern>()
        var sourceFiles = 0
        val seenFiles = HashSet<String>()

        for (root in roots) {
            if (!root.isDirectory) continue
            val files = root.walkTopDown()
                .filter { it.isFile && it.extension.equals("json", true) }
                .take(MAX_SIGNATURE_FILES)
            for (file in files) {
                if (patterns.size >= MAX_SIGNATURES) break
                if (file.length() !in 2L..MAX_FILE_BYTES.toLong()) continue
                val canonical = runCatching { file.canonicalPath }.getOrDefault(file.absolutePath)
                if (!seenFiles.add(canonical)) continue
                val entries = runCatching {
                    JSONArray(file.readText(Charsets.UTF_8))
                }.getOrNull() ?: continue
                sourceFiles++
                for (index in 0 until entries.length()) {
                    if (patterns.size >= MAX_SIGNATURES) break
                    val entry = entries.optJSONObject(index) ?: continue
                    val signatureText = entry.optString("sig", entry.optString("signature", ""))
                    val functionName = entry.optString("name", "").trim()
                    val rawTokens = signatureText.trim().split(Regex("\\s+")).filter { it.isNotBlank() }
                    if (rawTokens.size < 8 || rawTokens.size > image.size) continue
                    val signature = IntArray(rawTokens.size) { position ->
                        val token = rawTokens[position]
                        if (token == "??" || token == "?" || token == "**") -1
                        else token.toIntOrNull(16)?.takeIf { it in 0..255 } ?: -1
                    }
                    val anchorOffset = findAnchor(signature) ?: continue
                    val anchorKey = anchorKey(signature, anchorOffset)
                    val labelArray = entry.optJSONArray("labels")
                    val labels = mutableListOf<Label>()
                    if (labelArray != null) {
                        for (labelIndex in 0 until labelArray.length()) {
                            val label = labelArray.optJSONObject(labelIndex) ?: continue
                            val name = label.optString("name", "").trim()
                            val labelOffset = label.optInt("offset", -1)
                            if (name.isBlank() || labelOffset < 0 || labelOffset >= signature.size) continue
                            if (name.startsWith("loc_", true) || name.startsWith("text_", true)) continue
                            labels.add(Label(name, labelOffset))
                        }
                    }
                    // Many PsyQ packs put the exported routine name in the record's
                    // top-level "name" field and leave "labels" empty. Keep that entry:
                    // it is the most useful function name for a matched library routine.
                    if (labels.isEmpty() && !isUsefulFunctionName(functionName)) continue
                    patterns.add(
                        Pattern(
                            file.nameWithoutExtension + ":" + functionName.ifBlank { "anonymous" },
                            functionName,
                            signature, anchorOffset, anchorKey, labels
                        )
                    )
                }
            }
        }

        val buckets = HashMap<Long, MutableList<Pattern>>()
        patterns.forEach { pattern ->
            buckets.getOrPut(pattern.anchorKey) { mutableListOf() }.add(pattern)
        }

        val symbols = LinkedHashMap<Long, String>()
        val functionEntries = LinkedHashMap<Long, String>()
        val matched = HashSet<String>()
        var offset = 0
        while (offset + 4 <= image.size) {
            val key = wordKey(image, offset)
            val candidates = buckets[key]
            if (!candidates.isNullOrEmpty()) {
                candidates.forEach { pattern ->
                    val base = offset - pattern.anchorOffset
                    if (base < 0 || base + pattern.signature.size > image.size) return@forEach
                    if (!matches(image, base, pattern.signature)) return@forEach
                    val matchId = pattern.objectName + "@" + base
                    if (!matched.add(matchId)) return@forEach
                    val baseAddress = (loadAddress + base.toLong()) and 0xFFFF_FFFFL
                    if (isUsefulFunctionName(pattern.functionName)) {
                        symbols.putIfAbsent(baseAddress, pattern.functionName)
                        functionEntries.putIfAbsent(baseAddress, pattern.functionName)
                    }
                    val entryLabels = pattern.labels
                    entryLabels.forEach { label ->
                        val address = (loadAddress + base.toLong() + label.offset.toLong()) and 0xFFFF_FFFFL
                        symbols.putIfAbsent(address, label.name)
                        if ((label.offset and 3) == 0) {
                            functionEntries.putIfAbsent(address, label.name)
                        }
                    }
                }
            }
            offset += 4
        }

        return ScanResult(symbols, functionEntries, patterns.size, matched.size, sourceFiles)
    }

    private fun isUsefulFunctionName(name: String): Boolean {
        val value = name.trim()
        if (!value.matches(Regex("[A-Za-z_][A-Za-z0-9_.$@]{1,63}"))) return false
        return !value.equals("OBJ", true) &&
            !value.equals("UNKNOWN", true) &&
            !value.equals("ANONYMOUS", true) &&
            !value.startsWith("sub_", true) &&
            !value.startsWith("loc_", true) &&
            !value.startsWith("text_", true)
    }

    private fun findAnchor(signature: IntArray): Int? {
        var offset = 0
        while (offset + 4 <= signature.size) {
            if (signature[offset] >= 0 && signature[offset + 1] >= 0 &&
                signature[offset + 2] >= 0 && signature[offset + 3] >= 0
            ) return offset
            offset += 4
        }
        return null
    }

    private fun anchorKey(signature: IntArray, offset: Int): Long =
        ((signature[offset].toLong() and 0xFF) shl 24) or
            ((signature[offset + 1].toLong() and 0xFF) shl 16) or
            ((signature[offset + 2].toLong() and 0xFF) shl 8) or
            (signature[offset + 3].toLong() and 0xFF)

    private fun wordKey(image: ByteArray, offset: Int): Long =
        ((image[offset].toLong() and 0xFF) shl 24) or
            ((image[offset + 1].toLong() and 0xFF) shl 16) or
            ((image[offset + 2].toLong() and 0xFF) shl 8) or
            (image[offset + 3].toLong() and 0xFF)

    private fun matches(image: ByteArray, base: Int, signature: IntArray): Boolean {
        for (index in signature.indices) {
            val expected = signature[index]
            if (expected >= 0 && (image[base + index].toInt() and 0xFF) != expected) return false
        }
        return true
    }
}
