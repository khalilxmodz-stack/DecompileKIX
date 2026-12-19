#include <jni.h>
#include <capstone/capstone.h>

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string toHexBytes(const uint8_t* bytes, size_t size) {
    std::ostringstream out;
    out << std::uppercase << std::hex << std::setfill('0');
    for (size_t i = 0; i < size; ++i) {
        if (i) out << ' ';
        out << std::setw(2) << static_cast<unsigned int>(bytes[i]);
    }
    return out.str();
}

std::string instructionRow(uint64_t address,
                           const std::string& bytes,
                           const std::string& mnemonic,
                           const std::string& operands,
                           const char* kind,
                           size_t size) {
    std::ostringstream out;
    out << "0x" << std::uppercase << std::hex << std::setw(16)
        << std::setfill('0') << address << '\t'
        << bytes << '\t' << mnemonic << '\t' << operands << '\t'
        << kind << '\t' << std::dec << size << '\n';
    return out.str();
}

std::string makeError(const char* prefix, cs_err error) {
    std::ostringstream out;
    out << "# " << prefix << ": " << cs_strerror(error) << "\n";
    return out.str();
}

} // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_kix_decompile_NativeCapstone_versionNative(JNIEnv* env, jobject /* thiz */) {
    int major = 0;
    int minor = 0;
    const unsigned int combined = cs_version(&major, &minor);
    std::ostringstream out;
    out << major << "." << minor << " (API " << CS_API_MAJOR << "." << CS_API_MINOR
        << ", code " << combined << ")";
    return env->NewStringUTF(out.str().c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_kix_decompile_NativeCapstone_disassembleNative(
    JNIEnv* env,
    jobject /* thiz */,
    jbyteArray codeArray,
    jlong startAddress,
    jint architecture,
    jint mode,
    jint maxInstructions
) {
    if (codeArray == nullptr) {
        return env->NewStringUTF("# Capstone: input byte array is null\n");
    }

    const jsize length = env->GetArrayLength(codeArray);
    if (length <= 0) return env->NewStringUTF("");
    // The Kotlin caller streams bounded chunks. Keep a second hard guard here too.
    if (length > 2 * 1024 * 1024) {
        return env->NewStringUTF("# Capstone: chunk exceeds 2 MiB safety limit\n");
    }

    std::vector<uint8_t> bytes(static_cast<size_t>(length));
    env->GetByteArrayRegion(codeArray, 0, length,
                            reinterpret_cast<jbyte*>(bytes.data()));
    if (env->ExceptionCheck()) return nullptr;

    csh handle = 0;
    const cs_arch arch = static_cast<cs_arch>(architecture);
    const cs_mode disasmMode = static_cast<cs_mode>(static_cast<uint32_t>(mode));
    const cs_err openError = cs_open(arch, disasmMode, &handle);
    if (openError != CS_ERR_OK) {
        const std::string message = makeError("unable to open architecture", openError);
        return env->NewStringUTF(message.c_str());
    }

    cs_insn* instruction = cs_malloc(handle);
    if (instruction == nullptr) {
        cs_close(&handle);
        return env->NewStringUTF("# Capstone: unable to allocate instruction buffer\n");
    }

    const size_t hardLimit = static_cast<size_t>(
        std::clamp(maxInstructions, 1, 100000)
    );
    const bool isMips = arch == CS_ARCH_MIPS;
    const bool bigEndian = (static_cast<uint32_t>(mode) & CS_MODE_BIG_ENDIAN) != 0;

    const uint8_t* cursor = bytes.data();
    size_t remaining = bytes.size();
    uint64_t address = static_cast<uint64_t>(startAddress);
    size_t emitted = 0;
    std::string output;
    output.reserve(static_cast<size_t>(length) * 3);

    while (remaining > 0 && emitted < hardLimit) {
        if (cs_disasm_iter(handle, &cursor, &remaining, &address, instruction)) {
            output += instructionRow(
                instruction->address,
                toHexBytes(instruction->bytes, instruction->size),
                instruction->mnemonic,
                instruction->op_str,
                "INSN",
                instruction->size
            );
            ++emitted;
            continue;
        }

        // Do not drop an undecodable word. PS2 R5900 has MMI/COP2/VU-specific
        // encodings which a generic MIPS decoder may not know; preserve the raw
        // word and annotate the likely extension family for later analysis.
        const size_t step = isMips ? std::min<size_t>(4, remaining) : 1;
        uint32_t word = 0;
        if (isMips && step == 4) {
            if (bigEndian) {
                word = (static_cast<uint32_t>(cursor[0]) << 24) |
                       (static_cast<uint32_t>(cursor[1]) << 16) |
                       (static_cast<uint32_t>(cursor[2]) << 8) |
                       static_cast<uint32_t>(cursor[3]);
            } else {
                word = static_cast<uint32_t>(cursor[0]) |
                       (static_cast<uint32_t>(cursor[1]) << 8) |
                       (static_cast<uint32_t>(cursor[2]) << 16) |
                       (static_cast<uint32_t>(cursor[3]) << 24);
            }
        }

        std::ostringstream raw;
        if (isMips && step == 4) {
            const uint32_t primary = (word >> 26) & 0x3f;
            raw << "0x" << std::uppercase << std::hex << std::setw(8)
                << std::setfill('0') << word;
            if (primary == 0x1c) {
                raw << " ; possible R5900 MMI extension (raw word preserved)";
            } else if (primary == 0x12) {
                raw << " ; possible PS2 COP2/VU encoding (raw word preserved)";
            } else {
                raw << " ; unrecognized MIPS word (raw word preserved)";
            }
        } else {
            raw << "0x" << std::uppercase << std::hex << std::setw(2)
                << std::setfill('0') << static_cast<unsigned int>(cursor[0]);
        }

        output += instructionRow(
            address,
            toHexBytes(cursor, step),
            isMips ? ".word" : ".byte",
            raw.str(),
            "DATA",
            step
        );
        cursor += step;
        remaining -= step;
        address += step;
        ++emitted;
    }

    if (remaining > 0) {
        std::ostringstream note;
        note << "# instruction limit reached; " << std::dec << remaining
             << " bytes in this chunk were not decoded\n";
        output += note.str();
    }

    cs_free(instruction, 1);
    cs_close(&handle);
    return env->NewStringUTF(output.c_str());
}
