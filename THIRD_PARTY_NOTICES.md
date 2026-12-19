Third-party software included in DecompileKIX 0.6.0

Capstone Disassembly Engine
- Upstream: https://github.com/capstone-engine/capstone
- Pinned source tag: 6.0.0-Alpha11
- License: BSD 3-Clause
- License text: https://github.com/capstone-engine/capstone/blob/6.0.0-Alpha11/LICENSES/LICENSE_BSD_3_CLAUSE.txt

ps2kit R5900 / VU0 instruction tables
- Upstream: https://github.com/vs-sr-dev/ps2kit
- Adapted files: ee.py and vu.py (instruction maps, field decoding and operand formatting)
- License: MIT
- Copyright: Copyright (c) 2026 Samuele Voltan

MIT License

Copyright (c) 2026 Samuele Voltan

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

JADX and other references
- JADX: https://github.com/skylot/jadx (Apache-2.0)
- JADX Android integration example: https://github.com/jadx-decompiler/jadx-lib-android-example
- console-skill: https://github.com/Jakeschincariol/console-skill (workflow / format-analysis reference)

Capstone is compiled from source during the Android native build. The R5900/VU0 maps are adapted into Kotlin for the Android disassembly pipeline. The above notices identify the upstream projects and their respective licenses.
