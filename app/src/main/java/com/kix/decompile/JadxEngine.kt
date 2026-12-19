package com.kix.decompile

import jadx.api.JadxArgs
import jadx.api.JadxDecompiler
import jadx.api.impl.NoOpCodeCache
import jadx.api.impl.SimpleCodeWriter
import jadx.api.security.JadxSecurityFlag
import jadx.api.security.impl.JadxSecurity
import java.io.File
import java.util.function.Function

data class DecompileReport(
    val success: Boolean,
    val message: String,
    val sourceFiles: Int = 0,
    val resourceFiles: Int = 0,
    val outputDirectory: String = ""
)

/**
 * On-device DEX/APK decompiler powered by the official JADX library.
 *
 * Inputs are copied into a project before reaching this class. The engine writes only
 * under the selected project's output/jadx directory and never modifies the original.
 */
object JadxEngine {
    private val supportedExtensions = setOf("APK", "DEX", "AAB", "APKS", "XAPK", "JAR", "ZIP")

    fun supports(file: File): Boolean =
        file.isFile && file.extension.uppercase() in supportedExtensions

    fun decompile(inputFile: File, projectOutputDirectory: File): DecompileReport {
        if (!inputFile.isFile) {
            return DecompileReport(false, "The imported input file could not be found.")
        }
        if (!supports(inputFile)) {
            return DecompileReport(
                false,
                "JADX supports APK, DEX, AAB, APKS, XAPK, JAR and ZIP inputs in this build."
            )
        }

        val jadxOutput = File(projectOutputDirectory, "jadx")
        if (!jadxOutput.exists() && !jadxOutput.mkdirs()) {
            return DecompileReport(false, "Could not create the JADX output directory.")
        }

        return try {
            val args = JadxArgs().apply {
                inputFiles = listOf(inputFile)
                outDir = jadxOutput
                threadsCount = 1
                codeCache = NoOpCodeCache.INSTANCE
                codeWriterProvider = Function(::SimpleCodeWriter)

                // Android does not implement every desktop XML security feature used by JADX.
                val flags = JadxSecurityFlag.all()
                flags.remove(JadxSecurityFlag.SECURE_XML_PARSER)
                security = JadxSecurity(flags)

                // Avoid loading the optional class-set tree to reduce startup time and memory.
                isLoadJadxClsSetFile = false
            }

            JadxDecompiler(args).use { jadx ->
                jadx.load()
                jadx.save()
            }

            val sources = File(jadxOutput, "sources")
            val resources = File(jadxOutput, "resources")
            val sourceCount = countFiles(sources, ".java")
            val resourceCount = countFiles(resources, null)

            if (sourceCount == 0 && resourceCount == 0) {
                DecompileReport(
                    false,
                    "JADX opened the file but did not produce source or resource files. Check whether this is a supported APK/DEX container.",
                    outputDirectory = jadxOutput.absolutePath
                )
            } else {
                DecompileReport(
                    true,
                    "Decompilation completed. Generated $sourceCount Java source files and $resourceCount resource files.",
                    sourceCount,
                    resourceCount,
                    jadxOutput.absolutePath
                )
            }
        } catch (error: Throwable) {
            val reason = error.message?.takeIf { it.isNotBlank() } ?: error.javaClass.simpleName
            DecompileReport(
                false,
                "JADX failed: $reason. The original input was kept unchanged.",
                outputDirectory = jadxOutput.absolutePath
            )
        }
    }

    private fun countFiles(directory: File, extension: String?): Int {
        if (!directory.isDirectory) return 0
        return directory.walkTopDown()
            .filter { it.isFile && (extension == null || it.name.endsWith(extension, ignoreCase = true)) }
            .count()
    }
}
