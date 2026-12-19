package com.kix.decompile

import java.io.File
import java.util.Locale

/** Converts common MIPS/R5900 rows to annotated, instruction-level pseudo-C. */
internal object MipsPseudoCDecompiler {
    private data class Row(val address: Long, val mnemonic: String, val operands: String, val raw: String)
    private val rowPattern = Regex("^0x([0-9A-Fa-f]+)\\s{2,}(.+?)\\s{2,}([A-Za-z0-9_.]+)\\s*(.*?)$")

    fun generate(assembly: File, output: File, widthBits: Int): Int {
        require(assembly.isFile) { "MIPS Assembly listing not found." }
        var translated = 0
        var unknown = 0
        output.bufferedWriter(Charsets.UTF_8).use { w ->
            w.appendLine("/* DecompileKIX · MIPS/R5900 pseudo-C")
            w.appendLine(" * Instruction-level lift, not original source recovery.")
            w.appendLine(" * Delay slots, exceptions, coprocessor state and hardware side effects need validation.")
            w.appendLine(" */")
            w.appendLine("#include <stdint.h>")
            w.appendLine("typedef struct { uint64_t r[32], hi, lo, pc; } mips_cpu_t;")
            w.appendLine("extern uint64_t mips_load(mips_cpu_t *, uint64_t, unsigned);")
            w.appendLine("extern void mips_store(mips_cpu_t *, uint64_t, uint64_t, unsigned);")
            w.appendLine("extern void mips_branch(mips_cpu_t *, const char *, uint64_t, uint64_t);")
            w.appendLine("extern void mips_call(mips_cpu_t *, uint64_t);")
            w.appendLine("extern void mips_jump_reg(mips_cpu_t *, uint64_t);")
            w.appendLine("extern void mips_multdiv(mips_cpu_t *, const char *, uint64_t, uint64_t);")
            w.appendLine("extern void mips_fp_op(mips_cpu_t *, const char *, const char *);")
            w.appendLine("extern void mips_special(mips_cpu_t *, const char *, uint64_t);")
            w.appendLine()
            w.appendLine("/* Register model width: " + widthBits + " bits. */")
            w.appendLine("void mips_decompiled_block(mips_cpu_t *cpu) {")
            assembly.bufferedReader(Charsets.UTF_8).useLines { lines ->
                lines.forEach { line ->
                    val row = parseRow(line) ?: return@forEach
                    val text = translate(row)
                    if (text == null) {
                        unknown++
                        w.append("    /* Assembly-only: ").append(row.mnemonic)
                            .append(if (row.operands.isBlank()) "" else " " + row.operands)
                            .appendLine(" */")
                    } else {
                        w.append("    /* 0x").append(hex(row.address)).append("  ")
                            .append(row.raw.take(18)).append("  ").append(row.mnemonic)
                            .append(if (row.operands.isBlank()) "" else " " + row.operands)
                            .appendLine(" */")
                        w.append("    ").appendLine(text)
                        translated++
                    }
                }
            }
            w.appendLine("    return;")
            w.appendLine("}")
        }
        File(output.parentFile, output.nameWithoutExtension + "-summary.txt").writeText(buildString {
            appendLine("DecompileKIX · MIPS PSEUDO-C SUMMARY")
            appendLine("Register model: " + widthBits + "-bit")
            appendLine("Translated rows: " + translated)
            appendLine("Assembly-only/unknown rows: " + unknown)
            appendLine("Pseudo-C: " + output.name)
            appendLine()
            appendLine("Common integer, memory and branch instructions are lifted.")
            appendLine("Original function names, structures, classes and exact hardware behavior are not recovered.")
        }, Charsets.UTF_8)
        return translated
    }

    private fun parseRow(line: String): Row? {
        if (!line.startsWith("0x")) return null
        if (line.contains('\t')) {
            val f = line.split('\t')
            if (f.size < 4) return null
            val address = f[0].removePrefix("0x").toLongOrNull(16) ?: return null
            return Row(address, f[2].trim().lowercase(Locale.ROOT), f[3].substringBefore(" ;").trim(), f[1].trim())
        }
        val m = rowPattern.matchEntire(line) ?: return null
        val address = m.groupValues[1].toLongOrNull(16) ?: return null
        return Row(address, m.groupValues[3].lowercase(Locale.ROOT), m.groupValues[4].substringBefore(" ;").trim(), m.groupValues[2].trim())
    }

    private fun translate(row: Row): String? {
        val m = row.mnemonic
        val a = row.operands.split(',').map { it.trim() }.filter { it.isNotBlank() }
        fun r(i: Int) = reg(a.getOrNull(i) ?: "zero")
        fun imm(i: Int) = immediateLiteral(a.getOrNull(i) ?: "0")
        fun target() = targetLiteral(a.lastOrNull() ?: "0")
        return when (m) {
            "nop" -> "/* no operation */"
            "move", "mov" -> if (a.size >= 2) r(0) + " = " + r(1) + ";" else null
            "li" -> if (a.size >= 2) r(0) + " = " + imm(1) + ";" else null
            "lui" -> if (a.size >= 2) r(0) + " = (uint64_t)((" + imm(1) + ") << 16);" else null
            "add", "addu", "dadd", "daddu" -> if (a.size >= 3) r(0) + " = " + r(1) + " + " + r(2) + ";" else null
            "sub", "subu", "dsub", "dsubu" -> if (a.size >= 3) r(0) + " = " + r(1) + " - " + r(2) + ";" else null
            "and" -> if (a.size >= 3) r(0) + " = " + r(1) + " & " + r(2) + ";" else null
            "or" -> if (a.size >= 3) r(0) + " = " + r(1) + " | " + r(2) + ";" else null
            "xor" -> if (a.size >= 3) r(0) + " = " + r(1) + " ^ " + r(2) + ";" else null
            "nor" -> if (a.size >= 3) r(0) + " = ~(" + r(1) + " | " + r(2) + ");" else null
            "addi", "addiu", "daddi", "daddiu" -> if (a.size >= 3) r(0) + " = " + r(1) + " + (" + imm(2) + ");" else null
            "andi" -> if (a.size >= 3) r(0) + " = " + r(1) + " & (" + imm(2) + ");" else null
            "ori" -> if (a.size >= 3) r(0) + " = " + r(1) + " | (" + imm(2) + ");" else null
            "xori" -> if (a.size >= 3) r(0) + " = " + r(1) + " ^ (" + imm(2) + ");" else null
            "slti", "sltiu" -> if (a.size >= 3) r(0) + " = (" + r(1) + " < (" + imm(2) + "));" else null
            "slt", "sltu" -> if (a.size >= 3) r(0) + " = (" + r(1) + " < " + r(2) + ");" else null
            "sll", "dsll", "srl", "dsrl", "sra", "dsra", "sll32", "dsll32", "dsrl32", "dsra32" ->
                if (a.size >= 3) r(0) + " = " + r(1) + (if (m.contains("srl") || m.contains("sra")) " >> " else " << ") + imm(2) + ";" else null
            "sllv", "dsllv", "srlv", "dsrlv", "srav", "dsrav" ->
                if (a.size >= 3) r(0) + " = " + r(1) + (if (m.contains("srl") || m.contains("sra")) " >> " else " << ") + "(" + r(2) + " & 63);" else null
            "lb", "lbu", "lh", "lhu", "lw", "lwu", "ld", "lq" -> load(a, m)
            "sb", "sh", "sw", "sd", "sq" -> store(a, m)
            "beq", "bne", "beql", "bnel", "blez", "bgtz", "bltz", "bgez", "bltzal", "bgezal", "bc1t", "bc1f" ->
                "mips_branch(cpu, \"" + m + "\", " + conditionArgs(m, a) + ", " + target() + "); return;"
            "b", "j" -> "cpu->pc = " + target() + "; return;"
            "jal" -> "mips_call(cpu, " + target() + ");"
            "jr" -> if (a.firstOrNull()?.contains("ra", true) == true) "return;" else "mips_jump_reg(cpu, " + r(0) + "); return;"
            "jalr" -> "mips_special(cpu, \"jalr\", " + r(1) + ");"
            "mult", "multu", "div", "divu", "dmult", "dmultu", "ddiv", "ddivu" ->
                if (a.size >= 2) "mips_multdiv(cpu, \"" + m + "\", " + r(0) + ", " + r(1) + ");" else null
            "mfhi" -> if (a.isNotEmpty()) r(0) + " = cpu->hi;" else null
            "mflo" -> if (a.isNotEmpty()) r(0) + " = cpu->lo;" else null
            "mthi" -> if (a.isNotEmpty()) "cpu->hi = " + r(0) + ";" else null
            "mtlo" -> if (a.isNotEmpty()) "cpu->lo = " + r(0) + ";" else null
            "syscall", "break", "sync", "eret" -> "mips_special(cpu, \"" + m + "\", 0);"
            ".word", ".byte" -> null
            else -> if (m.startsWith("v") || m.startsWith("c.") || m.startsWith("bc"))
                "mips_fp_op(cpu, \"" + m + "\", \"" + row.operands.replace("\"", "") + "\");"
            else null
        }
    }

    private fun load(a: List<String>, m: String): String? {
        if (a.size < 2) return null
        val mem = parseMemory(a[1]) ?: return null
        val width = when (m) { "lb", "lbu" -> 8; "lh", "lhu" -> 16; "lw", "lwu" -> 32; else -> 64 }
        return reg(a[0]) + " = mips_load(cpu, " + reg(mem.second) + " + (" + mem.first + "), " + width + ");"
    }

    private fun store(a: List<String>, m: String): String? {
        if (a.size < 2) return null
        val mem = parseMemory(a[1]) ?: return null
        val width = when (m) { "sb" -> 8; "sh" -> 16; "sw" -> 32; else -> 64 }
        return "mips_store(cpu, " + reg(mem.second) + " + (" + mem.first + "), " + reg(a[0]) + ", " + width + ");"
    }

    private fun parseMemory(text: String): Pair<String, String>? {
        val m = Regex("(-?(?:0x[0-9a-fA-F]+|[0-9]+))\\((\\$?[A-Za-z0-9]+)\\)").matchEntire(text.trim()) ?: return null
        return immediateLiteral(m.groupValues[1]) to m.groupValues[2]
    }

    private fun conditionArgs(m: String, a: List<String>): String = when (m) {
        "beq", "beql", "bne", "bnel" -> reg(a.getOrNull(0) ?: "zero") + ", " + reg(a.getOrNull(1) ?: "zero")
        "blez", "bgtz", "bltz", "bgez", "bltzal", "bgezal" -> reg(a.getOrNull(0) ?: "zero")
        else -> "0"
    }

    private fun reg(input: String): String {
        val n = input.trim().removePrefix("\$").lowercase(Locale.ROOT)
        val idx = when (n) {
            "zero" -> 0; "at" -> 1; "v0" -> 2; "v1" -> 3
            "a0" -> 4; "a1" -> 5; "a2" -> 6; "a3" -> 7
            "t0" -> 8; "t1" -> 9; "t2" -> 10; "t3" -> 11
            "t4" -> 12; "t5" -> 13; "t6" -> 14; "t7" -> 15
            "s0" -> 16; "s1" -> 17; "s2" -> 18; "s3" -> 19
            "s4" -> 20; "s5" -> 21; "s6" -> 22; "s7" -> 23
            "t8" -> 24; "t9" -> 25; "k0" -> 26; "k1" -> 27
            "gp" -> 28; "sp" -> 29; "fp", "s8" -> 30; "ra" -> 31
            else -> n.removePrefix("r").toIntOrNull()?.coerceIn(0, 31) ?: 0
        }
        return "cpu->r[" + idx + "]"
    }

    private fun parseImmediate(t: String): Long {
        val s = t.trim().removePrefix("#")
        return when {
            s.startsWith("-0x", true) -> -(s.drop(3).toLongOrNull(16) ?: 0L)
            s.startsWith("0x", true) -> s.drop(2).toLongOrNull(16) ?: 0L
            else -> s.toLongOrNull() ?: 0L
        }
    }

    private fun immediateLiteral(t: String): String = parseImmediate(t).toString()
    private fun targetLiteral(t: String): String {
        val s = t.trim()
        return if (s.startsWith("0x", true)) "(uint64_t)0x" + java.lang.Long.toHexString(parseImmediate(s)) + "ULL"
        else "(uint64_t)" + parseImmediate(s)
    }
    private fun hex(v: Long): String = java.lang.Long.toHexString(v).uppercase(Locale.ROOT)
}
