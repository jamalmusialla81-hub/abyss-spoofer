//go:build ignore

// pack_assets.go — ran at build time by the Makefile.
// Reads plaintext source-assets/*, DOUBLE-encrypts each with
// ChaCha20-Poly1305 (outer) over AES-GCM (inner), writes blobs to assets/.
//
// Master key source order:
//   1. $ABYSS_KEY_HEX environment variable (64 hex chars)
//   2. ./key.secret file (64 hex chars)
//   3. embedded dev fallback (for `go run` inspection only — never ship)
//
// The Makefile reads key.secret and passes it both to this packer AND to
// the launcher build via -ldflags "-X main.keyHex=..." so they match.

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

func masterKey() []byte {
	if h := strings.TrimSpace(os.Getenv("ABYSS_KEY_HEX")); h != "" {
		if b, err := hex.DecodeString(h); err == nil && len(b) == 32 {
			return b
		}
	}
	if raw, err := os.ReadFile("key.secret"); err == nil {
		h := strings.TrimSpace(string(raw))
		if b, err := hex.DecodeString(h); err == nil && len(b) == 32 {
			return b
		}
	}
	fmt.Fprintln(os.Stderr, "[!] no key.secret and no ABYSS_KEY_HEX; falling back to DEV key (do not ship)")
	var k [32]byte
	a := [8]byte{0x9f, 0x3a, 0x71, 0xc4, 0xe8, 0x12, 0x5d, 0xa6}
	b := [8]byte{0x44, 0xbe, 0x02, 0x7f, 0x9c, 0x31, 0xe7, 0x18}
	c := [8]byte{0xd1, 0x6c, 0xa5, 0x08, 0x3e, 0xfa, 0x92, 0x77}
	d := [8]byte{0x25, 0x81, 0xcc, 0xb3, 0x47, 0x5e, 0x1b, 0xf0}
	for i := 0; i < 8; i++ {
		k[i] = a[i] ^ 0x5a
		k[8+i] = b[i] ^ 0xa5
		k[16+i] = c[i] ^ 0x3c
		k[24+i] = d[i] ^ 0xc3
	}
	return k[:]
}

// Must mirror main.go subKeys() exactly.
func subKeys() (chaKey, aesKey []byte) {
	m := masterKey()
	chaKey = make([]byte, 32)
	aesKey = make([]byte, 32)
	for i := 0; i < 32; i++ {
		chaKey[i] = m[i] ^ byte(0xa5^i)
		aesKey[i] = m[(i+13)%32] ^ byte(0x3c^(i*7))
	}
	return
}

func encrypt(pt []byte) ([]byte, error) {
	chaKey, aesKey := subKeys()

	// inner: AES-GCM
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aNonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, aNonce); err != nil {
		return nil, err
	}
	inner := gcm.Seal(nil, aNonce, pt, nil)
	innerBlob := append(aNonce, inner...)

	// outer: ChaCha20-Poly1305 (XChaCha, 24-byte nonce)
	cha, err := chacha20poly1305.NewX(chaKey)
	if err != nil {
		return nil, err
	}
	cNonce := make([]byte, cha.NonceSize())
	if _, err := io.ReadFull(rand.Reader, cNonce); err != nil {
		return nil, err
	}
	outer := cha.Seal(nil, cNonce, innerBlob, nil)
	return append(cNonce, outer...), nil
}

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

	pairs := []struct {
		src, blob, out, role string
	}{
		{filepath.Join(srcDir, "Abyss Spoofer.exe"), "a.dat", "s.exe", "run"},
		{filepath.Join(srcDir, "TosPermDisk.sys"), "b.dat", "TosPermDisk.sys", "driver"},
		{filepath.Join(srcDir, "INSTRUCTIONS.txt"), "c.dat", "", "instructions"},
		{filepath.Join(srcDir, "banner.txt"), "d.dat", "", "banner"},
	}

	mf := Manifest{}
	for _, p := range pairs {
		pt, err := os.ReadFile(p.src)
		if err != nil {
			panic(fmt.Errorf("read %s: %w", p.src, err))
		}
		ct, err := encrypt(pt)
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
	mfCT, err := encrypt(mfJSON)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, "m.dat"), mfCT, 0644); err != nil {
		panic(err)
	}
	fmt.Printf("  [enc] manifest              %d -> %d bytes\n", len(mfJSON), len(mfCT))
	fmt.Println("[+] pack complete.")
}
