package com.kix.decompile

import java.util.Locale

/**
 * PlayStation 2 Emotion Engine (Toshiba/Sony R5900) instruction decoder.
 *
 * Capstone provides the general MIPS baseline; this decoder overrides PS2
 * encodings which generic MIPS decoders commonly mislabel: LQ/SQ, MMI/MMI0-3,
 * HI1/LO1, PS2 COP0/COP1 details and VU0 macro-mode instructions.
 *
 * Adapted from the MIT-licensed ps2kit ee.py and vu.py instruction maps:
 * https://github.com/vs-sr-dev/ps2kit
 */
internal object R5900Decoder {
    private val gpr = arrayOf(
        "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
        "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
        "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
        "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra"
    )

    private data class Spec(val name: String, val form: String)
    private fun op(name: String, form: String) = Spec(name, form)
    private val R = "rd_rs_rt"

    private val primary = mapOf(
        0x02 to op("j", "jump"), 0x03 to op("jal", "jump"),
        0x04 to op("beq", "rs_rt_br"), 0x05 to op("bne", "rs_rt_br"),
        0x06 to op("blez", "rs_br"), 0x07 to op("bgtz", "rs_br"),
        0x08 to op("addi", "rt_rs_simm"), 0x09 to op("addiu", "rt_rs_simm"),
        0x0A to op("slti", "rt_rs_simm"), 0x0B to op("sltiu", "rt_rs_simm"),
        0x0C to op("andi", "rt_rs_uimm"), 0x0D to op("ori", "rt_rs_uimm"),
        0x0E to op("xori", "rt_rs_uimm"), 0x0F to op("lui", "rt_uimm"),
        0x14 to op("beql", "rs_rt_br"), 0x15 to op("bnel", "rs_rt_br"),
        0x16 to op("blezl", "rs_br"), 0x17 to op("bgtzl", "rs_br"),
        0x18 to op("daddi", "rt_rs_simm"), 0x19 to op("daddiu", "rt_rs_simm"),
        0x1A to op("ldl", "rt_mem"), 0x1B to op("ldr", "rt_mem"),
        0x1E to op("lq", "rt_mem"), 0x1F to op("sq", "rt_mem"),
        0x20 to op("lb", "rt_mem"), 0x21 to op("lh", "rt_mem"),
        0x22 to op("lwl", "rt_mem"), 0x23 to op("lw", "rt_mem"),
        0x24 to op("lbu", "rt_mem"), 0x25 to op("lhu", "rt_mem"),
        0x26 to op("lwr", "rt_mem"), 0x27 to op("lwu", "rt_mem"),
        0x28 to op("sb", "rt_mem"), 0x29 to op("sh", "rt_mem"),
        0x2A to op("swl", "rt_mem"), 0x2B to op("sw", "rt_mem"),
        0x2C to op("sdl", "rt_mem"), 0x2D to op("sdr", "rt_mem"),
        0x2E to op("swr", "rt_mem"), 0x2F to op("cache", "op_mem"),
        0x31 to op("lwc1", "ft_mem"), 0x33 to op("pref", "op_mem"),
        0x36 to op("lqc2", "vt_mem"), 0x37 to op("ld", "rt_mem"),
        0x39 to op("swc1", "ft_mem"), 0x3E to op("sqc2", "vt_mem"),
        0x3F to op("sd", "rt_mem")
    )

    private val special = mapOf(
        0x00 to op("sll", "rd_rt_sa"), 0x02 to op("srl", "rd_rt_sa"),
        0x03 to op("sra", "rd_rt_sa"), 0x04 to op("sllv", "rd_rt_rs"),
        0x06 to op("srlv", "rd_rt_rs"), 0x07 to op("srav", "rd_rt_rs"),
        0x08 to op("jr", "rs"), 0x09 to op("jalr", "rd_rs"),
        0x0A to op("movz", "rd_rs_rt"), 0x0B to op("movn", "rd_rs_rt"),
        0x0C to op("syscall", "code"), 0x0D to op("break", "code"),
        0x0F to op("sync", "sync"), 0x10 to op("mfhi", "rd"),
        0x11 to op("mthi", "rs"), 0x12 to op("mflo", "rd"),
        0x13 to op("mtlo", "rs"), 0x14 to op("dsllv", "rd_rt_rs"),
        0x16 to op("dsrlv", "rd_rt_rs"), 0x17 to op("dsrav", "rd_rt_rs"),
        0x18 to op("mult", R), 0x19 to op("multu", R),
        0x1A to op("div", "rs_rt"), 0x1B to op("divu", "rs_rt"),
        0x20 to op("add", R), 0x21 to op("addu", R),
        0x22 to op("sub", R), 0x23 to op("subu", R),
        0x24 to op("and", R), 0x25 to op("or", R),
        0x26 to op("xor", R), 0x27 to op("nor", R),
        0x28 to op("mfsa", "rd"), 0x29 to op("mtsa", "rs"),
        0x2A to op("slt", R), 0x2B to op("sltu", R),
        0x2C to op("dadd", R), 0x2D to op("daddu", R),
        0x2E to op("dsub", R), 0x2F to op("dsubu", R),
        0x30 to op("tge", "rs_rt"), 0x31 to op("tgeu", "rs_rt"),
        0x32 to op("tlt", "rs_rt"), 0x33 to op("tltu", "rs_rt"),
        0x34 to op("teq", "rs_rt"), 0x36 to op("tne", "rs_rt"),
        0x38 to op("dsll", "rd_rt_sa"), 0x3A to op("dsrl", "rd_rt_sa"),
        0x3B to op("dsra", "rd_rt_sa"), 0x3C to op("dsll32", "rd_rt_sa"),
        0x3E to op("dsrl32", "rd_rt_sa"), 0x3F to op("dsra32", "rd_rt_sa")
    )

    private val regimm = mapOf(
        0x00 to op("bltz", "rs_br"), 0x01 to op("bgez", "rs_br"),
        0x02 to op("bltzl", "rs_br"), 0x03 to op("bgezl", "rs_br"),
        0x08 to op("tgei", "rs_simm"), 0x09 to op("tgeiu", "rs_simm"),
        0x0A to op("tlti", "rs_simm"), 0x0B to op("tltiu", "rs_simm"),
        0x0C to op("teqi", "rs_simm"), 0x0E to op("tnei", "rs_simm"),
        0x10 to op("bltzal", "rs_br"), 0x11 to op("bgezal", "rs_br"),
        0x12 to op("bltzall", "rs_br"), 0x13 to op("bgezall", "rs_br"),
        0x18 to op("mtsab", "rs_simm"), 0x19 to op("mtsah", "rs_simm")
    )

    private val mmi = mapOf(
        0x00 to op("madd", R), 0x01 to op("maddu", R), 0x04 to op("plzcw", "rd_rs"),
        0x10 to op("mfhi1", "rd"), 0x11 to op("mthi1", "rs"),
        0x12 to op("mflo1", "rd"), 0x13 to op("mtlo1", "rs"),
        0x18 to op("mult1", R), 0x19 to op("multu1", R),
        0x1A to op("div1", "rs_rt"), 0x1B to op("divu1", "rs_rt"),
        0x20 to op("madd1", R), 0x21 to op("maddu1", R),
        0x34 to op("psllh", "rd_rt_sa"), 0x36 to op("psrlh", "rd_rt_sa"),
        0x37 to op("psrah", "rd_rt_sa"), 0x3C to op("psllw", "rd_rt_sa"),
        0x3E to op("psrlw", "rd_rt_sa"), 0x3F to op("psraw", "rd_rt_sa")
    )

    private val mmi0 = mapOf(
        0x00 to op("paddw", R), 0x01 to op("psubw", R), 0x02 to op("pcgtw", R),
        0x03 to op("pmaxw", R), 0x04 to op("paddh", R), 0x05 to op("psubh", R),
        0x06 to op("pcgth", R), 0x07 to op("pmaxh", R), 0x08 to op("paddb", R),
        0x09 to op("psubb", R), 0x0A to op("pcgtb", R), 0x10 to op("paddsw", R),
        0x11 to op("psubsw", R), 0x12 to op("pextlw", R), 0x13 to op("ppacw", R),
        0x14 to op("paddsh", R), 0x15 to op("psubsh", R), 0x16 to op("pextlh", R),
        0x17 to op("ppach", R), 0x18 to op("paddsb", R), 0x19 to op("psubsb", R),
        0x1A to op("pextlb", R), 0x1B to op("ppacb", R),
        0x1E to op("pext5", "rd_rt"), 0x1F to op("ppac5", "rd_rt")
    )

    private val mmi1 = mapOf(
        0x01 to op("pabsw", "rd_rt"), 0x02 to op("pceqw", R), 0x03 to op("pminw", R),
        0x04 to op("padsbh", R), 0x05 to op("pabsh", "rd_rt"), 0x06 to op("pceqh", R),
        0x07 to op("pminh", R), 0x0A to op("pceqb", R), 0x10 to op("padduw", R),
        0x11 to op("psubuw", R), 0x12 to op("pextuw", R), 0x14 to op("padduh", R),
        0x15 to op("psubuh", R), 0x16 to op("pextuh", R), 0x18 to op("paddub", R),
        0x19 to op("psubub", R), 0x1A to op("pextub", R), 0x1B to op("qfsrv", R)
    )

    private val mmi2 = mapOf(
        0x00 to op("pmaddw", R), 0x02 to op("psllvw", "rd_rt_rs"),
        0x03 to op("psrlvw", "rd_rt_rs"), 0x04 to op("pmsubw", R),
        0x08 to op("pmfhi", "rd"), 0x09 to op("pmflo", "rd"),
        0x0A to op("pinth", R), 0x0C to op("pmultw", R),
        0x0D to op("pdivw", "rs_rt"), 0x0E to op("pcpyld", R),
        0x10 to op("pmaddh", R), 0x11 to op("phmadh", R),
        0x12 to op("pand", R), 0x13 to op("pxor", R),
        0x14 to op("pmsubh", R), 0x15 to op("phmsbh", R),
        0x1A to op("pexeh", "rd_rt"), 0x1B to op("prevh", "rd_rt"),
        0x1C to op("pmulth", R), 0x1D to op("pdivbw", "rs_rt"),
        0x1E to op("pexew", "rd_rt"), 0x1F to op("prot3w", "rd_rt")
    )

    private val mmi3 = mapOf(
        0x00 to op("pmadduw", R), 0x03 to op("psravw", "rd_rt_rs"),
        0x08 to op("pmthi", "rs"), 0x09 to op("pmtlo", "rs"),
        0x0A to op("pinteh", R), 0x0C to op("pmultuw", R),
        0x0D to op("pdivuw", "rs_rt"), 0x0E to op("pcpyud", R),
        0x12 to op("por", R), 0x13 to op("pnor", R),
        0x1A to op("pexch", "rd_rt"), 0x1B to op("pcpyh", "rd_rt"),
        0x1E to op("pexcw", "rd_rt")
    )

    private val pmfhl = mapOf(
        0 to "pmfhl.lw", 1 to "pmfhl.uw", 2 to "pmfhl.slw",
        3 to "pmfhl.lh", 4 to "pmfhl.sh"
    )

    private val cop0C0 = mapOf(
        0x01 to "tlbr", 0x02 to "tlbwi", 0x06 to "tlbwr",
        0x08 to "tlbp", 0x18 to "eret", 0x38 to "ei", 0x39 to "di"
    )

    private val bc = mapOf(0 to "f", 1 to "t", 2 to "fl", 3 to "tl")

    private val cop1S = mapOf(
        0x00 to op("add.s", "fd_fs_ft"), 0x01 to op("sub.s", "fd_fs_ft"),
        0x02 to op("mul.s", "fd_fs_ft"), 0x03 to op("div.s", "fd_fs_ft"),
        0x04 to op("sqrt.s", "fd_ft"), 0x05 to op("abs.s", "fd_fs"),
        0x06 to op("mov.s", "fd_fs"), 0x07 to op("neg.s", "fd_fs"),
        0x16 to op("rsqrt.s", "fd_fs_ft"), 0x18 to op("adda.s", "fs_ft"),
        0x19 to op("suba.s", "fs_ft"), 0x1A to op("mula.s", "fs_ft"),
        0x1C to op("madd.s", "fd_fs_ft"), 0x1D to op("msub.s", "fd_fs_ft"),
        0x1E to op("madda.s", "fs_ft"), 0x1F to op("msuba.s", "fs_ft"),
        0x24 to op("cvt.w.s", "fd_fs"), 0x28 to op("max.s", "fd_fs_ft"),
        0x29 to op("min.s", "fd_fs_ft"), 0x30 to op("c.f.s", "fs_ft"),
        0x32 to op("c.eq.s", "fs_ft"), 0x34 to op("c.lt.s", "fs_ft"),
        0x36 to op("c.le.s", "fs_ft")
    )

    private val upper = buildMap<Int, Spec> {
        val names = listOf("add", "sub", "madd", "msub", "max", "mini", "mul")
        names.forEachIndexed { i, name ->
            "xyzw".forEachIndexed { lane, component ->
                put(i * 4 + lane, op(name + component, "fd_fs_ftbc"))
            }
        }
        putAll(mapOf(
            0x1C to op("mulq", "fd_fs_q"), 0x1D to op("maxi", "fd_fs_i"),
            0x1E to op("muli", "fd_fs_i"), 0x1F to op("minii", "fd_fs_i"),
            0x20 to op("addq", "fd_fs_q"), 0x21 to op("maddq", "fd_fs_q"),
            0x22 to op("addi", "fd_fs_i"), 0x23 to op("maddi", "fd_fs_i"),
            0x24 to op("subq", "fd_fs_q"), 0x25 to op("msubq", "fd_fs_q"),
            0x26 to op("subi", "fd_fs_i"), 0x27 to op("msubi", "fd_fs_i"),
            0x28 to op("add", "fd_fs_ft"), 0x29 to op("madd", "fd_fs_ft"),
            0x2A to op("mul", "fd_fs_ft"), 0x2B to op("max", "fd_fs_ft"),
            0x2C to op("sub", "fd_fs_ft"), 0x2D to op("msub", "fd_fs_ft"),
            0x2E to op("opmsub", "fd_fs_ft"), 0x2F to op("mini", "fd_fs_ft")
        ))
    }

    private val upperX = buildMap<Int, Spec> {
        val names = listOf("adda", "suba", "madda", "msuba")
        names.forEachIndexed { i, name ->
            "xyzw".forEachIndexed { lane, component ->
                put(i * 4 + lane, op(name + component, "acc_fs_ftbc"))
            }
        }
        "xyzw".forEachIndexed { lane, component ->
            put(0x18 + lane, op("mula" + component, "acc_fs_ftbc"))
        }
        putAll(mapOf(
            0x10 to op("itof0", "ft_fs"), 0x11 to op("itof4", "ft_fs"),
            0x12 to op("itof12", "ft_fs"), 0x13 to op("itof15", "ft_fs"),
            0x14 to op("ftoi0", "ft_fs"), 0x15 to op("ftoi4", "ft_fs"),
            0x16 to op("ftoi12", "ft_fs"), 0x17 to op("ftoi15", "ft_fs"),
            0x1C to op("mulaq", "acc_fs_q"), 0x1D to op("abs", "ft_fs"),
            0x1E to op("mulai", "acc_fs_i"), 0x1F to op("clipw", "fs_ftw"),
            0x20 to op("addaq", "acc_fs_q"), 0x21 to op("maddaq", "acc_fs_q"),
            0x22 to op("addai", "acc_fs_i"), 0x23 to op("maddai", "acc_fs_i"),
            0x24 to op("subaq", "acc_fs_q"), 0x25 to op("msubaq", "acc_fs_q"),
            0x26 to op("subai", "acc_fs_i"), 0x27 to op("msubai", "acc_fs_i"),
            0x28 to op("adda", "acc_fs_ft"), 0x29 to op("madda", "acc_fs_ft"),
            0x2A to op("mula", "acc_fs_ft"), 0x2C to op("suba", "acc_fs_ft"),
            0x2D to op("msuba", "acc_fs_ft"), 0x2E to op("opmula", "acc_fs_ft"),
            0x2F to op("nop", "")
        ))
    }

    private val lower = mapOf(
        0x00 to op("lq", "ft_imm_is"), 0x01 to op("sq", "fs_imm_it"),
        0x04 to op("ilw", "it_imm_is"), 0x05 to op("isw", "it_imm_is"),
        0x08 to op("iaddiu", "it_is_imm15"), 0x09 to op("isubiu", "it_is_imm15"),
        0x10 to op("fceq", "vi1_imm24"), 0x11 to op("fcset", "imm24"),
        0x12 to op("fcand", "vi1_imm24"), 0x13 to op("fcor", "vi1_imm24"),
        0x14 to op("fseq", "it_imm12"), 0x15 to op("fsset", "imm12"),
        0x16 to op("fsand", "it_imm12"), 0x17 to op("fsor", "it_imm12"),
        0x18 to op("fmeq", "it_is"), 0x1A to op("fmand", "it_is"),
        0x1B to op("fmor", "it_is"), 0x1C to op("fcget", "it"),
        0x20 to op("b", "br"), 0x21 to op("bal", "it_br"),
        0x24 to op("jr", "is"), 0x25 to op("jalr", "it_is"),
        0x28 to op("ibeq", "it_is_br"), 0x29 to op("ibne", "it_is_br"),
        0x2C to op("ibltz", "is_br"), 0x2D to op("ibgtz", "is_br"),
        0x2E to op("iblez", "is_br"), 0x2F to op("ibgez", "is_br")
    )

    private val lowerR = mapOf(
        0x30 to op("iadd", "id_is_it"), 0x31 to op("isub", "id_is_it"),
        0x32 to op("iaddi", "it_is_imm5"), 0x34 to op("iand", "id_is_it"),
        0x35 to op("ior", "id_is_it")
    )

    private val lowerX = mapOf(
        0x30 to op("move", "ft_fs"), 0x31 to op("mr32", "ft_fs"),
        0x34 to op("lqi", "ft_isinc"), 0x35 to op("sqi", "fs_itinc"),
        0x36 to op("lqd", "ft_isdec"), 0x37 to op("sqd", "fs_itdec"),
        0x38 to op("div", "q_fsf_ftf"), 0x39 to op("sqrt", "q_ftf"),
        0x3A to op("rsqrt", "q_fsf_ftf"), 0x3B to op("waitq", ""),
        0x3C to op("mtir", "it_fsf"), 0x3D to op("mfir", "ft_is"),
        0x3E to op("ilwr", "it_is_dest"), 0x3F to op("iswr", "it_is_dest"),
        0x40 to op("rnext", "ft_r"), 0x41 to op("rget", "ft_r"),
        0x42 to op("rinit", "r_fsf"), 0x43 to op("rxor", "r_fsf"),
        0x64 to op("mfp", "ft_p"), 0x68 to op("xtop", "it"),
        0x69 to op("xitop", "it"), 0x6C to op("xgkick", "is"),
        0x70 to op("esadd", "p_fs"), 0x71 to op("ersadd", "p_fs"),
        0x72 to op("eleng", "p_fs"), 0x73 to op("erleng", "p_fs"),
        0x74 to op("eatanxy", "p_fs"), 0x75 to op("eatanxz", "p_fs"),
        0x76 to op("esum", "p_fs"), 0x78 to op("esqrt", "p_fsf"),
        0x79 to op("ersqrt", "p_fsf"), 0x7A to op("ercpr", "p_fsf"),
        0x7B to op("waitp", ""), 0x7C to op("esin", "p_fsf"),
        0x7D to op("eatan", "p_fsf"), 0x7E to op("eexp", "p_fsf")
    )

    private val VU_LOWER_NOP = 0x8000033C.toInt()

    /**
     * Returns a canonical R5900 mnemonic and operands, or null for an unknown
     * encoding. The caller may ask Capstone for a baseline MIPS fallback.
     */
    fun decode(word: Int, address: Long): String? {
        if (word == 0) return "nop"
        val major = word ushr 26
        val rs = word ushr 21 and 31
        val rt = word ushr 16 and 31
        val rd = word ushr 11 and 31
        val sa = word ushr 6 and 31
        val funct = word and 63

        return when (major) {
            0x00 -> {
                val spec = special[funct] ?: return null
                val name = if (spec.name == "sync") {
                    if (sa == 0x10) "sync.p" else "sync.l"
                } else spec.name
                format(spec.copy(name = name), word, address)
            }
            0x01 -> {
                val spec = regimm[rt] ?: return null
                format(spec, word, address)
            }
            0x1C -> decodeMmi(word, address)
            0x10 -> decodeCop0(word, address)
            0x11 -> decodeCop1(word, address)
            0x12 -> decodeCop2(word, address)
            else -> {
                val spec = primary[major] ?: return null
                format(spec, word, address)
            }
        }
    }

    private fun decodeMmi(word: Int, address: Long): String? {
        val funct = word and 63
        val sa = word ushr 6 and 31
        val spec = when (funct) {
            0x08 -> mmi0[sa]
            0x28 -> mmi1[sa]
            0x09 -> mmi2[sa]
            0x29 -> mmi3[sa]
            0x30 -> pmfhl[sa]?.let { op(it, "rd") }
            0x31 -> if (sa == 0) op("pmthl.lw", "rs") else null
            else -> mmi[funct]
        } ?: return null
        return format(spec, word, address)
    }

    private fun decodeCop0(word: Int, address: Long): String? {
        val rs = word ushr 21 and 31
        val rt = word ushr 16 and 31
        val funct = word and 63
        return when {
            rs == 0x00 -> format(op("mfc0", "rt_c0"), word, address)
            rs == 0x04 -> format(op("mtc0", "rt_c0"), word, address)
            rs == 0x08 -> {
                val suffix = bc[rt] ?: return null
                format(op("bc0$suffix", "_br"), word, address)
            }
            rs == 0x10 -> {
                val name = cop0C0[funct] ?: return null
                name
            }
            else -> null
        }
    }

    private fun decodeCop1(word: Int, address: Long): String? {
        val rs = word ushr 21 and 31
        val rt = word ushr 16 and 31
        val funct = word and 63
        return when {
            rs == 0x00 -> format(op("mfc1", "rt_fs"), word, address)
            rs == 0x02 -> format(op("cfc1", "rt_fs"), word, address)
            rs == 0x04 -> format(op("mtc1", "rt_fs"), word, address)
            rs == 0x06 -> format(op("ctc1", "rt_fs"), word, address)
            rs == 0x08 -> {
                val suffix = bc[rt] ?: return null
                format(op("bc1$suffix", "_br"), word, address)
            }
            rs == 0x10 -> {
                val spec = cop1S[funct] ?: return null
                format(spec, word, address)
            }
            rs == 0x14 && funct == 0x20 -> format(op("cvt.s.w", "fd_fs"), word, address)
            else -> null
        }
    }

    private fun decodeCop2(word: Int, address: Long): String? {
        val rs = word ushr 21 and 31
        val rt = word ushr 16 and 31
        val funct = word and 63
        if (rs < 0x10) {
            val transfer = when (rs) {
                0x01 -> "qmfc2"
                0x02 -> "cfc2"
                0x05 -> "qmtc2"
                0x06 -> "ctc2"
                else -> null
            }
            if (transfer != null) {
                val suffix = if ((word and 1) != 0) ".i" else ".ni"
                return format(op(transfer + suffix, "rt_c2"), word, address)
            }
            if (rs == 0x08) {
                val suffix = bc[rt] ?: return null
                return format(op("bc2$suffix", "_br"), word, address)
            }
            return null
        }

        return when {
            funct < 0x30 -> decodeVuUpper(word)?.let { "v$it" }
            funct >= 0x3C -> {
                val x = ((word ushr 6) and 31) * 4 + (funct and 3)
                when {
                    x < 0x30 -> decodeVuUpperX(word, x)?.let { "v$it" }
                    x <= 0x43 -> decodeVuLowerX(word, x)?.let { "v$it" }
                    else -> null
                }
            }
            funct in lowerR -> decodeVuLower(
                0x80000000.toInt() or (word and 0x01FFFFFF), address
            )?.let { "v$it" }
            funct == 0x38 -> "vcallms 0x${(((word ushr 6) and 0x7FFF) shl 3).toString(16)}"
            funct == 0x39 -> "vcallmsr"
            else -> null
        }
    }


    /** Decode a 64-bit VU micro instruction as an upper/lower pair. */
    fun decodeVuMicroPair(lowerWord: Int, upperWord: Int, address: Long): String {
        val immediate = (upperWord ushr 31) != 0
        val upperText = if (immediate) "I = 0x" + String.format(Locale.ROOT, "%08X", lowerWord.toLong() and 0xFFFFFFFFL)
            else decodeVuUpper(upperWord) ?: "upper .word 0x" + String.format(Locale.ROOT, "%08X", upperWord.toLong() and 0xFFFFFFFFL)
        val lowerText = if (immediate) "lower nop" else
            decodeVuLower(0x80000000.toInt() or (lowerWord and 0x01FFFFFF), address)
                ?: "lower .word 0x" + String.format(Locale.ROOT, "%08X", lowerWord.toLong() and 0xFFFFFFFFL)
        val flags = buildList {
            if ((upperWord and 0x40000000) != 0) add("E")
            if ((upperWord and 0x20000000) != 0) add("M")
            if ((upperWord and 0x10000000) != 0) add("D")
            if ((upperWord and 0x08000000) != 0) add("T")
        }.joinToString("")
        return if (flags.isEmpty()) "U: $upperText  |  L: $lowerText" else "U: $upperText  |  L: $lowerText  ; flags=$flags"
    }

    fun isKnownVuMicroPair(lowerWord: Int, upperWord: Int): Boolean {
        if ((upperWord ushr 31) != 0) return true
        val funct = upperWord and 63
        val upperKnown = when {
            funct < 0x30 -> decodeVuUpper(upperWord) != null
            funct >= 0x3C -> {
                val x = ((upperWord ushr 6) and 31) * 4 + (funct and 3)
                x < 0x30 && decodeVuUpperX(upperWord, x) != null
            }
            else -> false
        }
        val lowerKnown = decodeVuLower(0x80000000.toInt() or (lowerWord and 0x01FFFFFF), 0L) != null
        return upperKnown || lowerKnown
    }

    private fun format(spec: Spec, word: Int, address: Long): String {
        val rs = word ushr 21 and 31
        val rt = word ushr 16 and 31
        val rd = word ushr 11 and 31
        val sa = word ushr 6 and 31
        val imm = word and 0xFFFF
        val signed = imm.toShort().toInt()
        val target = if (spec.form == "jump") {
            ((address + 4L) and 0xF0000000L) or
                ((word.toLong() and 0x03FFFFFFL) shl 2)
        } else {
            (address + 4L + (signed.toLong() shl 2)) and 0xFFFFFFFFL
        }
        val operands = when (spec.form) {
            "" -> ""
            "jump" -> hex(target)
            "code" -> hex(((word ushr 6) and 0xFFFFF).toLong())
            "sync" -> ""
            "rs_rt_br" -> "${gpr[rs]}, ${gpr[rt]}, ${hex(target)}"
            "rs_br" -> "${gpr[rs]}, ${hex(target)}"
            "_br" -> hex(target)
            "rt_rs_simm" -> "${gpr[rt]}, ${gpr[rs]}, ${signedHex(signed)}"
            "rt_rs_uimm" -> "${gpr[rt]}, ${gpr[rs]}, ${hex(imm.toLong())}"
            "rt_uimm" -> "${gpr[rt]}, ${hex(imm.toLong())}"
            "rs_simm" -> "${gpr[rs]}, ${signedHex(signed)}"
            "rt_mem" -> "${gpr[rt]}, ${signedHex(signed)}(${gpr[rs]})"
            "ft_mem" -> "$fPrefix$rt, ${signedHex(signed)}(${gpr[rs]})"
            "vt_mem" -> "vf$rt, ${signedHex(signed)}(${gpr[rs]})"
            "op_mem" -> "${hex(rt.toLong())}, ${signedHex(signed)}(${gpr[rs]})"
            "rd_rt_sa" -> "${gpr[rd]}, ${gpr[rt]}, $sa"
            "rd_rt_rs" -> "${gpr[rd]}, ${gpr[rt]}, ${gpr[rs]}"
            "rd_rs_rt" -> "${gpr[rd]}, ${gpr[rs]}, ${gpr[rt]}"
            "rd_rs" -> "${gpr[rd]}, ${gpr[rs]}"
            "rd_rt" -> "${gpr[rd]}, ${gpr[rt]}"
            "rs_rt" -> "${gpr[rs]}, ${gpr[rt]}"
            "rd" -> gpr[rd]
            "rs" -> gpr[rs]
            "rt_c0" -> "${gpr[rt]}, \$${rd}"
            "rt_fs" -> "${gpr[rt]}, $fPrefix$rd"
            "rt_c2" -> "${gpr[rt]}, ${if (spec.name.startsWith("q")) "vf" else "vi"}$rd"
            "fd_fs_ft" -> "$fPrefix$sa, $fPrefix$rd, $fPrefix$rt"
            "fd_fs" -> "$fPrefix$sa, $fPrefix$rd"
            "fd_ft" -> "$fPrefix$sa, $fPrefix$rt"
            "fs_ft" -> "$fPrefix$rd, $fPrefix$rt"
            else -> ""
        }
        return if (operands.isBlank()) spec.name else "${spec.name.padEnd(10)} $operands"
    }

    private const val fPrefix = "\$f"

    private fun decodeVuUpper(word: Int): String? {
        val funct = word and 63
        val spec = upper[funct] ?: return null
        return formatVuUpper(spec, word, funct)
    }

    private fun decodeVuUpperX(word: Int, x: Int): String? {
        val spec = upperX[x] ?: return null
        return formatVuUpper(spec, word, word and 63)
    }

    private fun formatVuUpper(spec: Spec, word: Int, opcode: Int): String {
        val t = word ushr 16 and 31
        val s = word ushr 11 and 31
        val d = word ushr 6 and 31
        val dst = vuDest(word)
        val operands = when (spec.form) {
            "fd_fs_ftbc" -> "vf$d, vf$s, vf$t${"xyzw"[opcode and 3]}"
            "acc_fs_ftbc" -> "acc, vf$s, vf$t${"xyzw"[opcode and 3]}"
            "fd_fs_q" -> "vf$d, vf$s, q"
            "fd_fs_i" -> "vf$d, vf$s, i"
            "fd_fs_ft" -> "vf$d, vf$s, vf$t"
            "acc_fs_q" -> "acc, vf$s, q"
            "acc_fs_i" -> "acc, vf$s, i"
            "acc_fs_ft" -> "acc, vf$s, vf$t"
            "ft_fs" -> "vf$t, vf$s"
            "fs_ftw" -> "vf$s, vf${t}w"
            else -> ""
        }
        val name = if (dst.isNotEmpty() && spec.form != "fs_ftw") "${spec.name}.$dst" else spec.name
        return if (operands.isBlank()) name else "${name.padEnd(10)} $operands"
    }

    private fun decodeVuLower(word: Int, address: Long): String? {
        if (word == VU_LOWER_NOP) return "nop"
        val major = word ushr 25
        val funct = word and 63
        val d = word ushr 6 and 31
        val spec = if (major == 0x40) {
            if (funct >= 0x3C) {
                val x = d * 4 + (funct and 3)
                lowerX[x]
            } else lowerR[funct]
        } else lower[major]
        spec ?: return null

        val t = word ushr 16 and 31
        val s = word ushr 11 and 31
        val dst = vuDest(word)
        val imm11raw = word and 0x7FF
        val imm11 = if ((imm11raw and 0x400) != 0) imm11raw - 0x800 else imm11raw
        val target = address + 8L + imm11.toLong() * 8L
        val fsf = "xyzw"[(word ushr 21) and 3]
        val ftf = "xyzw"[(word ushr 23) and 3]
        val imm5 = if ((d and 16) != 0) d - 32 else d
        val imm15 = ((word ushr 10) and 0x7800) or imm11raw

        val operands = when (spec.form) {
            "" -> ""
            "ft_imm_is" -> "vf$t, $imm11(vi$s)"
            "fs_imm_it" -> "vf$s, $imm11(vi$t)"
            "it_imm_is" -> "vi$t, $imm11(vi$s)"
            "it_is_imm15" -> "vi$t, vi$s, ${hex(imm15.toLong())}"
            "vi1_imm24" -> "vi1, ${hex((word and 0xFFFFFF).toLong())}"
            "imm24" -> hex((word and 0xFFFFFF).toLong())
            "it_imm12" -> "vi$t, ${hex((((word ushr 10) and 0x800) or imm11raw).toLong())}"
            "imm12" -> hex((((word ushr 10) and 0x800) or imm11raw).toLong())
            "it_is" -> "vi$t, vi$s"
            "it" -> "vi$t"
            "is" -> "vi$s"
            "br" -> hex(target)
            "it_br" -> "vi$t, ${hex(target)}"
            "it_is_br" -> "vi$t, vi$s, ${hex(target)}"
            "is_br" -> "vi$s, ${hex(target)}"
            "id_is_it" -> "vi$d, vi$s, vi$t"
            "it_is_imm5" -> "vi$t, vi$s, $imm5"
            "ft_fs" -> "vf$t, vf$s"
            "ft_isinc" -> "vf$t.$dst, (vi$s++)"
            "fs_itinc" -> "vf$s.$dst, (vi$t++)"
            "ft_isdec" -> "vf$t.$dst, (--vi$s)"
            "fs_itdec" -> "vf$s.$dst, (--vi$t)"
            "q_fsf_ftf" -> "q, vf$s.$fsf, vf$t.$ftf"
            "q_ftf" -> "q, vf$t.$ftf"
            "it_fsf" -> "vi$t, vf$s.$fsf"
            "ft_is" -> "vf$t.$dst, vi$s"
            "it_is_dest" -> "vi$t, (vi$s)"
            "ft_r" -> "vf$t.$dst, r"
            "r_fsf" -> "r, vf$s.$fsf"
            "ft_p" -> "vf$t.$dst, p"
            "p_fs" -> "p, vf$s"
            "p_fsf" -> "p, vf$s.$fsf"
            else -> ""
        }
        val name = if (dst.isNotEmpty() && spec.form in setOf(
                "ft_imm_is", "fs_imm_it", "ft_fs", "ft_isinc", "fs_itinc",
                "ft_isdec", "fs_itdec", "ft_is", "ft_r", "ft_p", "it_is_dest",
                "it_imm_is"
            )
        ) "${spec.name}.$dst" else spec.name
        return if (operands.isBlank()) name else "${name.padEnd(10)} $operands"
    }

    private fun decodeVuLowerX(word: Int, x: Int): String? {
        val spec = lowerX[x] ?: return null
        return formatVuLowerX(spec, word)
    }

    private fun formatVuLowerX(spec: Spec, word: Int): String? {
        // The x-extended operation uses the same field layout and operand
        // builder as the ordinary VU lower instruction.
        val d = word ushr 6 and 31
        val funct = word and 63
        val major = 0x40
        val rebuilt = (word and (31 shl 6).inv()) or (d shl 6) or (funct and 63)
        return decodeVuLowerAsSpec(rebuilt, spec)
    }

    private fun decodeVuLowerAsSpec(word: Int, spec: Spec): String? {
        val t = word ushr 16 and 31
        val s = word ushr 11 and 31
        val d = word ushr 6 and 31
        val dst = vuDest(word)
        val imm11raw = word and 0x7FF
        val imm11 = if ((imm11raw and 0x400) != 0) imm11raw - 0x800 else imm11raw
        val imm5 = if ((d and 16) != 0) d - 32 else d
        val imm15 = ((word ushr 10) and 0x7800) or imm11raw
        val fsf = "xyzw"[(word ushr 21) and 3]
        val ftf = "xyzw"[(word ushr 23) and 3]
        val operands = when (spec.form) {
            "" -> ""
            "ft_fs" -> "vf$t, vf$s"
            "ft_isinc" -> "vf$t.$dst, (vi$s++)"
            "fs_itinc" -> "vf$s.$dst, (vi$t++)"
            "ft_isdec" -> "vf$t.$dst, (--vi$s)"
            "fs_itdec" -> "vf$s.$dst, (--vi$t)"
            "q_fsf_ftf" -> "q, vf$s.$fsf, vf$t.$ftf"
            "q_ftf" -> "q, vf$t.$ftf"
            "it_fsf" -> "vi$t, vf$s.$fsf"
            "ft_is" -> "vf$t.$dst, vi$s"
            "it_is_dest" -> "vi$t, (vi$s)"
            "ft_r" -> "vf$t.$dst, r"
            "r_fsf" -> "r, vf$s.$fsf"
            "ft_p" -> "vf$t.$dst, p"
            "p_fs" -> "p, vf$s"
            "p_fsf" -> "p, vf$s.$fsf"
            else -> return null
        }
        val name = if (dst.isNotEmpty() && spec.form in setOf(
                "ft_fs", "ft_isinc", "fs_itinc", "ft_isdec", "fs_itdec",
                "ft_is", "ft_r", "ft_p", "it_is_dest"
            )
        ) "${spec.name}.$dst" else spec.name
        return if (operands.isBlank()) name else "${name.padEnd(10)} $operands"
    }

    private fun vuDest(word: Int): String = buildString {
        "xyzw".forEachIndexed { index, char ->
            if (((word ushr (24 - index)) and 1) != 0) append(char)
        }
    }

    private fun hex(value: Long): String = "0x" + value.toULong().toString(16).uppercase()
    private fun signedHex(value: Int): String =
        if (value < 0) "-0x${(-value).toString(16).uppercase()}"
        else "0x${value.toString(16).uppercase()}"
}
