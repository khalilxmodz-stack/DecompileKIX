# DecompileKIX

DecompileKIX is an Android reverse-engineering workspace. It keeps every imported input in its own project and writes analysis output beside it.

## Current features (0.2.0)

- Modern dark Jetpack Compose interface.
- Import files through Android's system document picker.
- Create one isolated project folder per imported file.
- Preserve the original file in `input/`; analysis results are written to `output/`.
- Remember projects across app restarts using local project metadata.
- Workspace path: `/storage/emulated/0/decompileKIX/FILES/`.

## Active decompiler: JADX

The app integrates the official JADX core and DEX input plugin (JADX 1.5.6) for on-device decompilation of APK, DEX, AAB, APKS, XAPK, JAR and ZIP inputs.

For each supported project, choose **Decompile to Java**. Generated files are written to:

```text
FILES/<Project>/
├── input/
│   └── original-file.apk
└── output/
    └── jadx/
        ├── sources/
        └── resources/
```

The engine uses a single worker thread, disables the optional code cache and avoids loading the optional class-set tree to reduce memory use on phones. The app can preview generated Java source files and keeps the original input unchanged.

Decompiled Java is an approximation, not the original developer source. Obfuscation and unsupported code patterns may reduce the output. JADX does not reconstruct original native C/C++ source from `.so` or ELF binaries.

## Planned analysis modules

- ELF: executable headers, sections, symbols and architecture-aware disassembly/pseudocode.
- ISO 9660: volume descriptors, boot metadata, directory tree and extraction.
- Native code: C/C++ source reconstruction is not guaranteed; native analysis will present disassembly and approximate pseudocode where supported.

## Build

GitHub Actions builds a debug APK on every push to `main` and uploads it as the `DecompileKIX-debug` artifact.

- Android Gradle Plugin 8.7.3
- Kotlin 2.0.21
- Gradle 8.9
- Java 17
- Jetpack Compose
- JADX core and DEX input 1.5.6

## Storage permission

To create the requested shared-storage directory on Android 11 or newer, the app asks the user to enable **All files access** in Android settings. The directory is created after that permission is granted. This is a powerful permission and should only be enabled when the user wants DecompileKIX to manage its workspace.

## Reference and credits

- [JADX](https://github.com/skylot/jadx) (Apache-2.0), used as the APK/DEX-to-Java decompiler library.
- [JADX Android library example](https://github.com/jadx-decompiler/jadx-lib-android-example), used as the integration reference for on-device settings.
- [Jakeschincariol/console-skill](https://github.com/Jakeschincariol/console-skill), used as a workflow reference for structured ISO/ELF analysis and per-project state.

DecompileKIX is a separate Android application. No copyrighted game ISOs, extracted game data, or third-party APK samples are bundled in the repository.
