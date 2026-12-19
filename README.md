# DecompileKIX

DecompileKIX is an Android reverse-engineering workspace for importing files and organizing analysis projects locally.

## Current app foundation

- Modern dark Jetpack Compose interface.
- Import files through Android's system file picker.
- Create one isolated project folder for each imported file.
- Store the original input under `input/` and reserve `output/` for extracted or decompiled results.
- Keep a small project metadata file so imported projects appear again after restarting the app.
- Workspace path: `/storage/emulated/0/decompileKIX/FILES/`.

## Build

The GitHub Actions workflow builds a debug APK on every push to `main` and uploads it as the `DecompileKIX-debug` artifact.

The project uses Android Gradle Plugin 8.7.3, Kotlin 2.0.21, Gradle 8.9, Java 17 and Jetpack Compose.

## Storage permission

To create the requested shared-storage directory on Android 11 or newer, the app asks the user to enable **All files access** in Android settings. The directory is created after that permission is granted. This is a powerful Android permission and should only be enabled when the user wants DecompileKIX to manage its workspace.

## Analysis engine status

This initial version is the application shell and project-import foundation. APK/DEX, ELF, ISO and archive decompilers/disassemblers are not bundled yet. A readable decompilation is not always the original source code: native binaries generally produce disassembly or approximate pseudocode.

## Reference

The project takes workflow inspiration from [Jakeschincariol/console-skill](https://github.com/Jakeschincariol/console-skill), especially its structured ISO/ELF inspection, per-project workspace, and resumable analysis approach. DecompileKIX is a separate Android application; no game images or extracted game data from that repository are included.
