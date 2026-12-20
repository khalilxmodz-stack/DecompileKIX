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

    private fun decodeWord(address: Long, offset: Int, word: Long): Instruction {
        val op = ((word ushr 26) and 0x3F).toInt()
        val rs = ((word ushr 21) and 31).toInt()
        val rt = ((word ushr 16) and 31).toInt()
        val rd = ((word ushr 11) and 31).toInt()
        val sh = ((word ushr 6) and 31).toInt()
        val fn = (word and 0x3F).toInt()
        val imm = (word and 0xFFFF).toInt().toShort().toInt()
        val uimm = (word and 0xFFFF).toInt()
        val jumpTarget = (((address + 4L) and 0xF0000000L) or ((word and 0x03FFFFFFL) shl 2)) and ADDRESS_MASK
        val branchTarget = (address + 4L + (imm.toLong() shl 2)) and ADDRESS_MASK
        val r = "\$" + registerNames[rs]
        val t = "\$" + registerNames[rt]
        val d = "\$" + registerNames[rd]
        val simm = if (imm < 0) "-0x" + hex((-imm).toLong()) else "0x" + hex(imm.toLong())
        val ui = "0x" + hex(uimm.toLong())
        val mem = simm + "(" + r + ")"

        fun ins(
            name: String,
            args: String = "",
            flow: FlowKind = FlowKind.NONE,
            target: Long? = null,
            condition: String? = null
        ) = Instruction(address, offset, word, name, args, flow, target, condition, rs, rt, rd, imm)

        if (word == 0L) return ins("nop")
        return when (op) {
            0x00 -> when (fn) {
                0x00 -> ins("sll", "$d, $t, $sh")
                0x02 -> ins("srl", "$d, $t, $sh")
                0x03 -> ins("sra", "$d, $t, $sh")
                0x04 -> ins("sllv", "$d, $t, $r")
                0x06 -> ins("srlv", "$d, $t, $r")
                0x07 -> ins("srav", "$d, $t, $r")
                0x08 -> ins("jr", r, if (rs == 31) FlowKind.RETURN else FlowKind.INDIRECT_JUMP)
                0x09 -> ins("jalr", "$d, $r", FlowKind.INDIRECT_CALL)
                0x0C -> ins("syscall", "0x" + hex((word ushr 6) and 0xFFFFF))
                0x0D -> ins("break", "0x" + hex((word ushr 6) and 0xFFFFF))
                0x10 -> ins("mfhi", d)
                0x11 -> ins("mthi", r)
                0x12 -> ins("mflo", d)
                0x13 -> ins("mtlo", r)
                0x18 -> ins("mult", "$r, $t")
                0x19 -> ins("multu", "$r, $t")
                0x1A -> ins("div", "$r, $t")
                0x1B -> ins("divu", "$r, $t")
                0x20 -> ins("add", "$d, $r, $t")
                0x21 -> ins("addu", "$d, $r, $t")
                0x22 -> ins("sub", "$d, $r, $t")
                0x23 -> ins("subu", "$d, $r, $t")
                0x24 -> ins("and", "$d, $r, $t")
                0x25 -> ins("or", "$d, $r, $t")
                0x26 -> ins("xor", "$d, $r, $t")
                0x27 -> ins("nor", "$d, $r, $t")
                0x2A -> ins("slt", "$d, $r, $t")
                0x2B -> ins("sltu", "$d, $r, $t")
                else -> ins(".word", "0x" + hex(word))
            }
            0x01 -> {
                val pair = when (rt) {
                    0x00 -> "bltz" to (r + " < 0")
                    0x01 -> "bgez" to (r + " >= 0")
                    0x10 -> "bltzal" to (r + " < 0")
                    0x11 -> "bgezal" to (r + " >= 0")
                    else -> null
                }
                if (pair == null) ins(".word", "0x" + hex(word))
                else ins(pair.first, r + ", 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, pair.second)
            }
            0x02 -> ins("j", "0x" + hex(jumpTarget), FlowKind.JUMP, jumpTarget)
            0x03 -> ins("jal", "0x" + hex(jumpTarget), FlowKind.CALL, jumpTarget)
            0x04 -> ins("beq", "$r, $t, 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, r + " == " + t)
            0x05 -> ins("bne", "$r, $t, 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, r + " != " + t)
            0x06 -> ins("blez", "$r, 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, r + " <= 0")
            0x07 -> ins("bgtz", "$r, 0x" + hex(branchTarget), FlowKind.CONDITIONAL, branchTarget, r + " > 0")
            0x08 -> ins("addi", "$t, $r, $simm")
            0x09 -> ins("addiu", "$t, $r, $simm")
            0x0A -> ins("slti", "$t, $r, $simm")
            0x0B -> ins("sltiu", "$t, $r, $simm")
            0x0C -> ins("andi", "$t, $r, $ui")
            0x0D -> ins("ori", "$t, $r, $ui")
            0x0E -> ins("xori", "$t, $r, $ui")
            0x0F -> ins("lui", "$t, $ui")
            0x10 -> {
                val copRs = rs
                val cop0Names = arrayOf(
                    "Index", "Random", "EntryLo", "BPC", "Context", "BDA", "PIDMASK", "DCIC",
                    "BadVaddr", "BDAM", "EntryHi", "BPCM", "Status", "Cause", "EPC", "PRId"
                )
                when {
                    copRs == 0 -> ins("mfc0", t + ", \$" + cop0Names.getOrElse(rd) { "C$rd" })
                    copRs == 4 -> ins("mtc0", t + ", \$" + cop0Names.getOrElse(rd) { "C$rd" })
                    copRs == 16 && fn == 0x10 -> ins("rfe")
                    else -> ins(".word", "0x" + hex(word) + " ; COP0")
                }
            }
            0x11 -> ins(".word", "0x" + hex(word) + " ; COP1 unavailable on retail PS1")
            0x12 -> decodeCop2(address, offset, word, rs, rt, rd, imm)
            0x13 -> ins(".word", "0x" + hex(word) + " ; COP3 unavailable")
            0x20 -> ins("lb", "$t, $mem")
            0x21 -> ins("lh", "$t, $mem")
            0x22 -> ins("lwl", "$t, $mem")
            0x23 -> ins("lw", "$t, $mem")
            0x24 -> ins("lbu", "$t, $mem")
            0x25 -> ins("lhu", "$t, $mem")
            0x26 -> ins("lwr", "$t, $mem")
            0x28 -> ins("sb", "$t, $mem")
            0x29 -> ins("sh", "$t, $mem")
            0x2A -> ins("swl", "$t, $mem")
            0x2B -> ins("sw", "$t, $mem")
            0x2E -> ins("swr", "$t, $mem")
            0x30 -> ins("ll", "$t, $mem")
            0x31 -> ins("lwc1", "$t, $mem")
            0x32 -> ins("lwc2", "$t, $mem")
            0x33 -> ins("lwc3", "$t, $mem")
            0x38 -> ins("sc", "$t, $mem")
            0x39 -> ins("swc1", "$t, $mem")
            0x3A -> ins("swc2", "$t, $mem")
            0x3B -> ins("swc3", "$t, $mem")
            else -> ins(".word", "0x" + hex(word))
        }
    }

    private fun decodeCop2(
        address: Long, offset: Int, word: Long, copRs: Int, rt: Int, rd: Int, imm: Int
    ): Instruction {
        val controlCommand = (word and (1L shl 25)) != 0L
        val function = (word and 0x3F).toInt()
        if (controlCommand) {
            val name = gteCommands[function] ?: return Instruction(
                address, offset, word, ".word", "0x" + hex(word) + " ; unknown GTE command"
            )
            val sf = (word ushr 19) and 1L
            val matrix = (word ushr 17) and 3L
            val vector = (word ushr 15) and 3L
            val translation = (word ushr 13) and 3L
            val lm = (word ushr 10) and 1L
            return Instruction(
                address, offset, word, name,
                " ; sf=$sf,m=$matrix,v=$vector,cv=$translation,lm=$lm",
                rs = copRs, rt = rt, rd = rd, immediate = imm
            )
        }
        return when (copRs) {
            0 -> Instruction(address, offset, word, "mfc2", "\$" + registerNames[rt] + ", \$" + gteDataRegisters[rd])
            2 -> Instruction(address, offset, word, "cfc2", "\$" + registerNames[rt] + ", \$" + gteControlRegisters[rd])
            4 -> Instruction(address, offset, word, "mtc2", "\$" + registerNames[rt] + ", \$" + gteDataRegisters[rd])
            6 -> Instruction(address, offset, word, "ctc2", "\$" + registerNames[rt] + ", \$" + gteControlRegisters[rd])
            8 -> {
                val target = (address + 4L + (imm.toLong() shl 2)) and ADDRESS_MASK
                val taken = (rt and 1) != 0
                Instruction(
                    address, offset, word, if (taken) "bc2t" else "bc2f",
                    "0x" + hex(target), FlowKind.CONDITIONAL, target,
                    if (taken) "GTE_FLAG != 0" else "GTE_FLAG == 0",
                    copRs, rt, rd, imm
                )
            }
            else -> Instruction(address, offset, word, ".word", "0x" + hex(word) + " ; COP2")
        }
    }

    private fun jsonEscape(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\n", "\\n").replace("\r", "\\r")
}
