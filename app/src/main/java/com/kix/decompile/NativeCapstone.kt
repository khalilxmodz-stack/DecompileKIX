package com.kix.decompile

/**
 * JNI bridge to the pinned Capstone native library.
 * Native code is bundled for armeabi-v7a and arm64-v8a.
 */
internal object NativeCapstone {
    // Capstone 6.0.0-Alpha11 public enum values from include/capstone/capstone.h.
    const val ARCH_MOS65XX: Int = 12
    const val MODE_MOS65XX_6502: Int = 1 shl 1

    val isAvailable: Boolean by lazy {
        runCatching {
            System.loadLibrary("kixcapstone")
            versionNative().isNotBlank()
        }.getOrDefault(false)
    }

    fun version(): String =
        if (isAvailable) runCatching { versionNative() }.getOrDefault("Capstone (version unavailable)")
        else "Capstone native library is unavailable for this ABI."

    fun disassemble(
        bytes: ByteArray,
        address: Long,
        architecture: Int,
        mode: Int,
        maxInstructions: Int = 70000
    ): String {
        check(isAvailable) {
            "Capstone could not be loaded. Reinstall the APK built with the native libraries for this CPU architecture."
        }
        return disassembleNative(bytes, address, architecture, mode, maxInstructions)
    }

    private external fun versionNative(): String

    private external fun disassembleNative(
        code: ByteArray,
        address: Long,
        architecture: Int,
        mode: Int,
        maxInstructions: Int
    ): String
}
