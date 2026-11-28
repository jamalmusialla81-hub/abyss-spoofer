# abyss-spoofer

**PRIVATE.** Do not fork, share, or make public. The AES master key lives in
`main.go` and `pack_assets.go`; publishing this repo exposes it and anyone
can decrypt the bundled kernel driver out of any shipped `Abyss.exe`.

Single-file Windows x64 launcher that bundles the rebranded Abyss Spoofer
exe, its signed kernel driver, the instructions and the banner as AES-GCM
encrypted blobs. Decrypts at runtime into an ACL-locked drop directory,
self-elevates to admin via UAC, offers a tiny menu, and hands off to the
embedded spoofer.

## Build

```
make
```

Output: `built/Abyss.exe` (~1.8 MB after UPX --best --lzma).

Requirements (one-time):

```
brew install go upx
go install mvdan.cc/garble@latest
export PATH="$PATH:$(go env GOPATH)/bin"
```

## Layout

| path                      | what it is                                          |
|---------------------------|-----------------------------------------------------|
| `main.go`                 | launcher source — elevation, decrypt, UI, drop, run |
| `pack_assets.go`          | build-time asset encryptor (uses `//go:build ignore`) |
| `source-assets/`          | plaintext inputs (DO NOT distribute)                |
| `assets/` *(gitignored)*  | generated encrypted blobs                           |
| `built/` *(gitignored)*   | the shipping `Abyss.exe`                            |
| `Makefile`                | one-command build pipeline                          |

## Pipeline

```
source-assets/*          ->  pack_assets.go  ->  assets/*.dat
   (AES-GCM encrypt, 32-byte key split into XOR-mixed chunks)

main.go + assets/*.dat   ->  garble -literals -tiny go build
   (string-literal obfuscation, identifier scrambling, line-number strip)

built/Abyss.unpacked.exe ->  upx --best --lzma  ->  built/Abyss.exe
   (LZMA packer, ~45% ratio)
```

## Runtime

1. refuse under debugger (`IsDebuggerPresent` + `CheckRemoteDebuggerPresent`)
2. self-elevate via `ShellExecuteW("runas", ...)` if not admin
3. switch console to UTF-8 + size + black/white + title
4. decrypt + render banner
5. menu:
   - `[1]` decrypt all blobs, drop to `C:\ProgramData\Abyss\.run\` with
     ACLs stripped to SYSTEM + Administrators and Hidden+System attrs,
     spawn the dropped exe and wait
   - `[I]` decrypt + paginate instructions
   - `[0]` exit

Files PERSIST across launches because the embedded spoofer installs a
Windows service (`AbyssSvc`) whose `ImagePath` points at the dropped exe.
Wiping between runs would break boot-time re-apply.

## Threat model

Protects against:
- someone who grabs the shipped `Abyss.exe` and tries to extract the `.sys`
  without running it (encrypted; no plaintext driver on disk)
- a non-admin on the target machine (drop dir is SYSTEM+Admins only)
- casual `strings` / hex-editor inspection (garble + UPX; audit shows zero
  sensitive strings in the final exe)
- naive debugger attach (bails silently)

Does NOT protect against:
- an admin on the target machine (ACLs grant them access by definition)
- a determined reverser with IDA + an afternoon (anyone saying otherwise is
  selling you Themida)
- Windows SmartScreen warning on first launch (the exe is not code-signed;
  user must click through "Run anyway")
- Defender heuristics (expected to flag; add the exclusion per instructions)

## What is NOT obfuscable

The embedded spoofer exe and `TosPermDisk.sys` kernel driver are
compiled binaries from an upstream build we do not have source for. We
patched visible brand strings and repackaged them. Their internal structure
is unchanged. Re-signing the driver with a new identity would require the
original source + a kernel-mode EV code-signing cert.

## Legal

For personal use. Spoofing hardware IDs may violate the terms of service of
any game you use it with, and running a signed kernel driver always
carries risk. You accept both.
