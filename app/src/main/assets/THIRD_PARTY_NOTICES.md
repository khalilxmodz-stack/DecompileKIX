# Third-party software notices

## Capstone disassembly framework

DecompileKIX builds Capstone 6.0.0-Alpha11 as a static native library for Android. This build enables the MIPS backend and the MOS65XX backend (MOS 6502). Capstone is distributed under the BSD 3-Clause license.

Copyright (c) 2013, COSEINC. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
3. Neither the name of the developer(s) nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Upstream source and license: https://github.com/capstone-engine/capstone/tree/6.0.0-Alpha11

## radare2 / libr interoperability

The Android app does not bundle or statically link radare2/libr. It exports an .r2 analysis script that can be opened in an external radare2 installation. radare2 core is primarily LGPLv3; individual plugins and dependencies may have different licenses. Do not treat radare2/libr as BSD-licensed.

Upstream license information: https://github.com/radareorg/radare2/blob/master/COPYING.md
Android build instructions: https://github.com/radareorg/radare2/blob/master/doc/android.md
