# abyss-spoofer

**PRIVATE for now.** If you flip it public: the `key.secret` file is
gitignored and never pushed. Anyone cloning the public repo and running
`make keygen && make` gets a working build with THEIR key, independent of
yours. The production key stays only on your mac + inside shipped exes.

Single Windows x64 executable that bundles the rebranded Abyss Spoofer
exe, its signed kernel driver, the instructions and the banner as
**double-encrypted** blobs (ChaCha20-Poly1305 over AES-GCM). Decrypts at
runtime into an ACL-locked drop directory, self-elevates, offers an
interactive menu or a scriptable subprocess mode.

## Quick build

```
make keygen      # once, generates key.secret (32 random bytes, hex)
make             # pack + obfuscate + pack + verify
```

Output: `built/Abyss.exe` (~2.98 MB).

Requirements (one-time):

```
brew install go upx
go install mvdan.cc/garble@latest
export PATH="$PATH:$(go env GOPATH)/bin"
```

## CLI — launcher-friendly

The exe can run standalone OR be subprocess-spawned by your launcher:

| invocation                      | behavior                                                 |
|---------------------------------|----------------------------------------------------------|
| `Abyss.exe`                     | interactive menu (Launch / Instructions / Exit)          |
| `Abyss.exe --silent`            | skip menu, run spoofer with blank game name              |
| `Abyss.exe --auto cs2.exe`      | skip menu, press [1], type `cs2.exe`, enter              |
| `Abyss.exe --version`           | print build tag, exit 0                                  |
| `Abyss.exe --skip-checks`       | dev only — bypass anti-debug/vm/reverser bail            |

**Exit codes** for your launcher to branch on:

```
 0    success
 1    spoofer sub-process returned an error
 2    staging failed (couldn't make %ProgramData%\Abyss\.run)
 3    drop failed (couldn't write dropped files)
10    needs administrator (UAC declined)
11    refused — debugger / VM / reverser process detected
20    corrupt bundle (decryption failed; wrong key.secret?)
```

Example — Rust/C#/Node launcher pattern:

```
spawn("Abyss.exe", ["--auto", "cs2.exe"]) → wait → inspect exit code
```

## Protection stack (what stops what)

| layer                      | technique                                                      | stops                                      |
|----------------------------|----------------------------------------------------------------|--------------------------------------------|
| key externalization        | `key.secret` gitignored, injected at build via `-ldflags "-X"` | key leaking with a public repo             |
| double AEAD                | ChaCha20-Poly1305(AES-GCM(plaintext))                          | reverser must break two layers             |
| derived sub-keys           | both layers' keys derived from master via distinct XOR mixes   | master dump ≠ instant decrypt              |
| string obfuscation         | `garble -literals -tiny`                                       | `strings` / grep finding brand or API refs |
| packer                     | `upx --best --lzma`                                            | casual unpack from memory                  |
| anti-debug (x3)            | PEB + `CheckRemoteDebuggerPresent` + `NtQueryInformationProcess` (DebugPort + DebugFlags) | attached debugger          |
| anti-VM (x3)               | WMI system model + VM MAC OUIs + VM-guest DLL presence         | sandbox / VM analysis                      |
| anti-reverser-process      | enumerates processes, bails on IDA/x64dbg/x32dbg/OllyDbg/WinDbg/dnSpy/CheatEngine/ProcessHacker/SystemInformer/Fiddler/Wireshark/HTTPDebugger/Ghidra/Scylla/DIE/PETools/LordPE | passive reversing while it runs |
| periodic re-check          | background goroutine re-checks every 15s                       | tools launched after process start         |
| delayed decrypt            | driver blob only decrypted when `[1]` fires, zeroed after drop | shorter plaintext-in-RAM window            |
| ACL-locked drop            | `icacls /inheritance:r /grant:r SYSTEM Administrators`         | non-admin file copy                        |
| hidden+system attr         | drop dir invisible to casual browsers                          | accidental discovery                       |

## What does NOT exist in this build (yet)

- **Self-tamper hash trailer** — SHA256-of-self verified at startup. Cat-and-mouse with UPX; skip for now. If a patched exe breaks the hash check, the check itself can be patched too. Only useful combined with (next).
- **Stage-1 / stage-2 memory loader** — the current `Abyss.exe` is monolithic. A reverser can still dump its in-process memory to extract the decrypted blobs at the moment they're loaded. A stage-1 loader that unpacks a stage-2 exe into RAM via `MemoryModule`-style PE loader and never writes it to disk raises the bar significantly. ~500 extra lines, Windows-specific knowledge, worth doing separately.
- **Online license check** — the ONLY thing that comes close to IDA-proof. Server issues per-launch session keys; cert-pinned; obfuscated protocol. Requires infrastructure Sam does not have yet.
- **Code signing** — a $300/yr Sectigo cert kills the SmartScreen "unknown publisher" warning. Doesn't affect reversing difficulty, just UX.

## Honest claims — what IS stopped and what ISN'T

| Attack                                                       | Stopped?   |
|--------------------------------------------------------------|------------|
| Random user grabs the shipped .exe, tries to extract .sys    | **Yes**    |
| Non-admin on the target machine copies the dropped files     | **Yes**    |
| `strings` / hex-editor grep of `Abyss.exe`                   | **Yes**    |
| Attaching x64dbg / IDA / OllyDbg to a running `Abyss.exe`    | **Yes**    |
| Running inside a sandbox / VM for malware-analysis           | **Yes**    |
| Memory dump of the running process by an attached analyst    | **Partial** — delayed decrypt shortens window but doesn't close it |
| Static analysis of the decrypted PE sections after a dump    | **No**     |
| Pro reverser with IDA + an afternoon                         | **No**     |
| Admin on the target machine wants the dropped `.sys`         | **No**     |
| Windows SmartScreen on first launch                          | **No**     |
| Windows Defender heuristics flagging the bundle              | **No**     |

Nothing on-disk beats a pro reverser. If you ever want to raise the floor further, the order of return-on-effort is: **online license check → memory loader (stage1/stage2) → custom packer → code signing → VMProtect-grade commercial packer ($$$)**.

## Layout

```
.
├── .gitignore         (excludes built/, assets/, key.secret, /*.exe at root)
├── README.md
├── Makefile           (keygen, pack, build, upx, verify, clean)
├── go.mod / go.sum
├── main.go            (launcher: elevation, decrypt, UI, drop, run, CLI)
├── pack_assets.go     (build-time ChaCha20+AES encryptor, //go:build ignore)
├── key.secret         (GITIGNORED — the 32-byte master key, hex-encoded)
├── source-assets/
│   ├── Abyss Spoofer.exe
│   ├── TosPermDisk.sys
│   ├── INSTRUCTIONS.txt
│   └── banner.txt
├── assets/            (gitignored — generated .dat blobs)
└── built/             (gitignored — Abyss.exe + Abyss.unpacked.exe)
```

## Pipeline

```
source-assets/*  ──►  pack_assets.go (reads key.secret via env)
                      AES-GCM(plaintext, inner_key, random_nonce)
                   ├► ChaCha20-Poly1305(inner, outer_key, random_nonce)
                   └► assets/{a,b,c,d,m}.dat

main.go +         ──►  garble -literals -tiny build
assets/*.dat         -ldflags "-s -w -X main.keyHex=$(cat key.secret)"
                      → built/Abyss.unpacked.exe  (~8 MB)

                  ──►  upx --best --lzma
                       → built/Abyss.exe  (~3 MB)
```

## Legal

For personal use. Hardware-ID spoofing may violate the terms of any game
you use it with. Loading signed kernel drivers always carries risk. You
accept both. This repo is private and the shipped binary is a tool; the
tool itself does no harm until a human points it at a game.
