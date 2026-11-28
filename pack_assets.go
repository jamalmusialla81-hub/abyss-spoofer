//go:build ignore

// pack_assets.go — ran at build-time on the mac.
// Takes the plaintext Abyss Spoofer files, AES-GCM encrypts each with a
// per-blob random nonce under a hardcoded master key (same key the
// launcher knows at runtime), writes blobs into ./assets/.
//
// Build: go run pack_assets.go
// Not shipped. Stays in /scratchpad/abyss-launcher/ on the mac.

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// master key — kept identical to the one the launcher derives at runtime.
// 32 bytes, split into chunks so a casual `strings` grep over this source
// (and the compiled binary) doesn't surface the full key in one piece.
func masterKey() []byte {
	var k [32]byte
	// four 8-byte chunks, XOR-mixed at assembly time
	a := [8]byte{0x9f, 0x3a, 0x71, 0xc4, 0xe8, 0x12, 0x5d, 0xa6}
	b := [8]byte{0x44, 0xbe, 0x02, 0x7f, 0x9c, 0x31, 0xe7, 0x18}
	c := [8]byte{0xd1, 0x6c, 0xa5, 0x08, 0x3e, 0xfa, 0x92, 0x77}
	d := [8]byte{0x25, 0x81, 0xcc, 0xb3, 0x47, 0x5e, 0x1b, 0xf0}
	for i := 0; i < 8; i++ {
		k[i]    = a[i] ^ 0x5a
		k[8+i]  = b[i] ^ 0xa5
		k[16+i] = c[i] ^ 0x3c
		k[24+i] = d[i] ^ 0xc3
	}
	return k[:]
}

func encrypt(key, pt []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, pt, nil), nil
}

// Manifest shape:
//   { "entries": [ { "blob": "a.dat", "out": "s.exe", "role": "run" }, ... ] }
// role in {"run","driver","instructions","banner"}. The runtime picks the
// "run" entry as the process to spawn, so no plaintext filename constants
// need to live in the launcher binary.

type Entry struct {
	Blob string `json:"blob"`
	Out  string `json:"out"`
	Role string `json:"role"`
}
type Manifest struct {
	Entries []Entry `json:"entries"`
}

func main() {
	srcDir := "./source-assets"
	dstDir := "./assets"

	if err := os.MkdirAll(dstDir, 0755); err != nil {
		panic(err)
	}

	// anonymized blob + drop names — the dropped exe is "s.exe", the
	// driver keeps its ORIGINAL filename because the spoofer exe hardcodes
	// "TosPermDisk.sys is not next to the exe" as the sibling it looks for
	// (we deliberately did not patch that reference during the rebrand).
	pairs := []struct {
		src, blob, out, role string
	}{
		{filepath.Join(srcDir, "Abyss Spoofer.exe"),  "a.dat", "s.exe",           "run"},
		{filepath.Join(srcDir, "TosPermDisk.sys"),    "b.dat", "TosPermDisk.sys", "driver"},
		{filepath.Join(srcDir, "INSTRUCTIONS.txt"),   "c.dat", "",                "instructions"},
		{filepath.Join(srcDir, "banner.txt"),         "d.dat", "",                "banner"},
	}

	key := masterKey()
	mf := Manifest{}

	for _, p := range pairs {
		pt, err := os.ReadFile(p.src)
		if err != nil {
			panic(fmt.Errorf("read %s: %w", p.src, err))
		}
		ct, err := encrypt(key, pt)
		if err != nil {
			panic(err)
		}
		dst := filepath.Join(dstDir, p.blob)
		if err := os.WriteFile(dst, ct, 0644); err != nil {
			panic(err)
		}
		mf.Entries = append(mf.Entries, Entry{Blob: p.blob, Out: p.out, Role: p.role})
		fmt.Printf("  [enc] %-20s  %d -> %d bytes  -> %s (%s)\n", filepath.Base(p.src), len(pt), len(ct), p.blob, p.role)
	}

	mfJSON, _ := json.Marshal(mf)
	mfCT, err := encrypt(key, mfJSON)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, "m.dat"), mfCT, 0644); err != nil {
		panic(err)
	}
	fmt.Printf("  [enc] manifest              %d -> %d bytes\n", len(mfJSON), len(mfCT))
	fmt.Println("[+] pack complete.")
}
