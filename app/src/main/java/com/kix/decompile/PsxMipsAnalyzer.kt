package com.kix.decompile

import java.io.File
import java.util.ArrayDeque
import java.util.Locale

/** PlayStation 1 R3000A / MIPS-I analyzer. */
internal object PsxMipsAnalyzer {
    private const val ADDRESS_MASK = 0xFFFF_FFFFL
    private const val MAX_REACHABLE_INSTRUCTIONS = 250_000
    private const val MAX_FUNCTIONS = 8_000
    private const val MAX_PROLOGUE_CANDIDATES = 2_000

    private enum class FlowKind { NONE, CONDITIONAL, JUMP, CALL, RETURN, INDIRECT_JUMP, INDIRECT_CALL }

    private data class Instruction(
        val address: Long, val offset: Int, val word: Long,
        val mnemonic: String, val operands: String,
        val flow: FlowKind = FlowKind.NONE, val target: Long? = null,
        val branchCondition: String? = null,
        val rs: Int = 0, val rt: Int = 0, val rd: Int = 0, val immediate: Int = 0
    )

    private data class FunctionWork(
        val address: Long,
        val roots: LinkedHashSet<String> = LinkedHashSet(),
        val instructions: LinkedHashMap<Long, Instruction> = LinkedHashMap(),
        val blocks: LinkedHashSet<Long> = LinkedHashSet(),
        val endReasons: LinkedHashSet<String> = LinkedHashSet()
    )

    private data class CallEdge(val from: Long, val target: Long, val caller: Long)
    private data class FlowEdge(val from: Long, val to: Long?, val kind: String)
    private data class OverlayEvent(val address: Long, val caller: Long, val api: String, val note: String)

    private val registerNames = arrayOf(
        "zero","at","v0","v1","a0","a1","a2","a3",
        "t0","t1","t2","t3","t4","t5","t6","t7",
        "s0","s1","s2","s3","s4","s5","s6","s7",
        "t8","t9","k0","k1","gp","sp","fp","ra"
    )

    private val gteDataRegisters = arrayOf(
        "VXY0","VZ0","VXY1","VZ1","VXY2","VZ2","RGBC","OTZ",
        "IR0","IR1","IR2","IR3","SXY0","SXY1","SXY2","SXYP",
        "SZ0","SZ1","SZ2","SZ3","RGB0","RGB1","RGB2","RES1",
        "MAC0","MAC1","MAC2","MAC3","IRGB","ORGB","LZCS","LZCR"
    )

    private val gteControlRegisters = arrayOf(
        "R11R12","R13R21","R22R23","R31R32","R33","TRX","TRY","TRZ",
        "L11L12","L13L21","L22L23","L31L32","L33","RBK","GBK","BBK",
        "LR1LR2","LR3LG1","LG2LG3","LB1LB2","LB3","RFC","GFC","BFC",
        "OFX","OFY","H","DQA","DQB","ZSF3","ZSF4","FLAG"
    )

    private val gteCommands = mapOf(
        0x01 to "RTPS", 0x06 to "NCLIP", 0x0C to "OP",
        0x10 to "DPCS", 0x11 to "INTPL", 0x12 to "MVMVA",
        0x13 to "NCDS", 0x14 to "CDP", 0x16 to "NCDT",
        0x1B to "NCCS", 0x1C to "CC", 0x1E to "NCS",
        0x20 to "NCT", 0x28 to "SQR", 0x29 to "DCPL",
        0x2A to "DPCT", 0x2D to "AVSZ3", 0x2E to "AVSZ4",
        0x30 to "RTPT", 0x3D to "GPF", 0x3E to "GPL", 0x3F to "NCCT"
    )

    private fun hex(value: Long, width: Int = 8): String =
        java.lang.Long.toHexString(value and ADDRESS_MASK).uppercase(Locale.ROOT).padStart(width, '0')

    private fun readWord(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xFF) or
            ((bytes[offset + 1].toLong() and 0xFF) shl 8) or
            ((bytes[offset + 2].toLong() and 0xFF) shl 16) or
            ((bytes[offset + 3].toLong() and 0xFF) shl 24)

    private fun jsonEscape(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\n", "\\n").replace("\r", "\\r")
}
