package com.kix.decompile

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.util.Locale
import java.util.zip.CRC32
import java.util.zip.DeflaterOutputStream

/**
 * Decodes NES CHR-ROM 2bpp planar tiles into grayscale PNG atlases.
 * The preview is intentionally palette-neutral: pattern data is shown without
 * guessing the game's background/sprite palettes or nametable composition.
 */
internal object NesChrTileDecoder {
    private const val TILE_BYTES = 16L
    private const val TILES_PER_PAGE = 256
    private const val GRID = 16
    private const val TILE_SIZE = 8
    private const val IMAGE_SIZE = GRID * TILE_SIZE
    private const val MAX_PREVIEW_TILES = 32768

    fun decode(chrFile: File?, outputDirectory: File): String {
        if (chrFile == null || !chrFile.isFile || chrFile.length() == 0L) {
            File(outputDirectory, "nes-chr-tiles-index.txt").writeText(
                "No CHR-ROM was present in the cartridge image. The game may use CHR-RAM.\n",
                Charsets.UTF_8
            )
            return "No CHR-ROM found; CHR-RAM cartridges need runtime PPU capture."
        }

        val totalBytes = chrFile.length()
        val fullTileCount = totalBytes / TILE_BYTES
        val previewTileCount = minOf(fullTileCount, MAX_PREVIEW_TILES.toLong()).toInt()
        val trailingBytes = (totalBytes % TILE_BYTES).toInt()
        val previewRoot = File(outputDirectory, "nes-chr-tiles")
        if (!previewRoot.exists() && !previewRoot.mkdirs()) {
            error("Could not create NES CHR tile preview folder.")
        }

        val pageCount = (previewTileCount + TILES_PER_PAGE - 1) / TILES_PER_PAGE
        RandomAccessFile(chrFile, "r").use { input ->
            for (page in 0 until pageCount) {
                val firstTile = page * TILES_PER_PAGE
                val count = minOf(TILES_PER_PAGE, previewTileCount - firstTile)
                val image = File(previewRoot, "page-" + page.toString().padStart(3, '0') + ".png")
                writeAtlas(input, image, firstTile, count)
            }
        }

        File(outputDirectory, "nes-chr-tiles-index.txt").writeText(buildString {
            appendLine("DecompileKIX · NES CHR 2bpp TILE PREVIEW")
            appendLine("Input: ${chrFile.name}")
            appendLine("CHR bytes: $totalBytes")
            appendLine("Complete 8x8 tiles: $fullTileCount")
            appendLine("Previewed tiles: $previewTileCount")
            appendLine("Atlas pages: $pageCount")
            appendLine("Trailing incomplete tile bytes: $trailingBytes")
            appendLine("Pixel levels: 0=black, 1=dark gray, 2=light gray, 3=white.")
            appendLine("This is palette-neutral pattern data, not final on-screen colors.")
            appendLine("Background/sprite palettes, nametables, attribute tables and mapper CHR banking are not reconstructed here.")
            if (previewTileCount < fullTileCount) {
                appendLine("Preview cap reached; remaining tiles stay available in chr-rom.bin.")
            }
            appendLine()
            for (page in 0 until pageCount) {
                val first = page * TILES_PER_PAGE
                val last = minOf(previewTileCount, first + TILES_PER_PAGE) - 1
                appendLine(
                    "page-" + page.toString().padStart(3, '0') + ".png : tiles $first..$last"
                )
            }
            appendLine("Folder: nes-chr-tiles/")
        }, Charsets.UTF_8)

        return "Decoded $previewTileCount CHR tile(s) into $pageCount grayscale PNG atlas page(s)."
    }

    private fun writeAtlas(
        input: RandomAccessFile,
        target: File,
        firstTile: Int,
        tileCount: Int
    ) {
        val pixels = ByteArray(IMAGE_SIZE * IMAGE_SIZE)
        val tile = ByteArray(TILE_BYTES.toInt())

        for (localTile in 0 until tileCount) {
            val absoluteTile = firstTile + localTile
            input.seek(absoluteTile.toLong() * TILE_BYTES)
            input.readFully(tile)

            val tileX = (localTile % GRID) * TILE_SIZE
            val tileY = (localTile / GRID) * TILE_SIZE
            for (y in 0 until TILE_SIZE) {
                val plane0 = tile[y].toInt() and 0xFF
                val plane1 = tile[y + 8].toInt() and 0xFF
                for (x in 0 until TILE_SIZE) {
                    val bit = 7 - x
                    val colorIndex = ((plane0 ushr bit) and 1) or (((plane1 ushr bit) and 1) shl 1)
                    pixels[(tileY + y) * IMAGE_SIZE + tileX + x] = (colorIndex * 85).toByte()
                }
            }
        }

        writeGrayscalePng(target, IMAGE_SIZE, IMAGE_SIZE, pixels)
    }

    private fun writeGrayscalePng(target: File, width: Int, height: Int, pixels: ByteArray) {
        require(pixels.size == width * height) { "Invalid PNG pixel buffer size." }
        val raw = ByteArrayOutputStream(height * (width + 1))
        for (y in 0 until height) {
            raw.write(0) // PNG filter type 0 (None).
            raw.write(pixels, y * width, width)
        }

        val compressed = ByteArrayOutputStream()
        DeflaterOutputStream(compressed).use { it.write(raw.toByteArray()) }

        FileOutputStream(target).use { output ->
            output.write(byteArrayOf(137.toByte(), 80, 78, 71, 13, 10, 26, 10))
            val header = ByteArrayOutputStream()
            DataOutputStream(header).use { data ->
                data.writeInt(width)
                data.writeInt(height)
                data.writeByte(8) // bit depth
                data.writeByte(0) // grayscale
                data.writeByte(0) // compression
                data.writeByte(0) // filter
                data.writeByte(0) // no interlace
            }
            writeChunk(output, "IHDR", header.toByteArray())
            writeChunk(output, "IDAT", compressed.toByteArray())
            writeChunk(output, "IEND", ByteArray(0))
        }
    }

    private fun writeChunk(output: FileOutputStream, type: String, data: ByteArray) {
        val typeBytes = type.toByteArray(Charsets.US_ASCII)
        writeInt(output, data.size)
        output.write(typeBytes)
        output.write(data)
        val crc = CRC32()
        crc.update(typeBytes)
        crc.update(data)
        writeInt(output, crc.value.toInt())
    }

    private fun writeInt(output: FileOutputStream, value: Int) {
        output.write((value ushr 24) and 0xFF)
        output.write((value ushr 16) and 0xFF)
        output.write((value ushr 8) and 0xFF)
        output.write(value and 0xFF)
    }
}
