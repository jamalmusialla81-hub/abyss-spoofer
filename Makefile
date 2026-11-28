# Abyss Spoofer — single-file launcher build.
#
# Produces built/Abyss.exe: a double-encrypted (ChaCha20-Poly1305 over
# AES-GCM), garble-obfuscated, UPX-packed Windows x64 console exe.
#
# Requirements (one-time):
#   brew install go upx
#   go install mvdan.cc/garble@latest
#   export PATH="$$PATH:$$(go env GOPATH)/bin"
#
# Targets:
#   make keygen       -> generate ./key.secret (32 random bytes, hex-encoded)
#   make              -> clean + pack + build + upx + verify
#   make pack         -> encrypt source-assets/* with key.secret -> assets/*.dat
#   make build        -> garble cross-compile for windows/amd64 with -ldflags "-X"
#   make upx          -> UPX --best --lzma pack
#   make verify       -> string-leakage audit
#   make clean        -> remove built/ and assets/
#
# The same key.secret is used by:
#   - pack_assets.go (reads via ABYSS_KEY_HEX env var)
#   - main.go        (receives via go build -ldflags "-X main.keyHex=...")
# The two must match or decryption at runtime fails.

GOPATH_BIN := $(shell go env GOPATH)/bin
GARBLE     := $(GOPATH_BIN)/garble

OUT        := built/Abyss.exe
UNPACKED   := built/Abyss.unpacked.exe
KEYFILE    := key.secret

.PHONY: all keygen pack build upx verify clean

all: $(KEYFILE) clean pack build upx verify
	@echo ""
	@echo "[+] done. ship: $(OUT)"
	@ls -la $(OUT)

keygen:
	@if [ -f $(KEYFILE) ]; then \
		echo "[!] $(KEYFILE) already exists — refusing to overwrite."; \
		echo "    delete it manually if you want a fresh key (will invalidate all previous builds)."; \
		exit 1; \
	fi
	@head -c 32 /dev/urandom | xxd -p | tr -d '\n' > $(KEYFILE)
	@echo "" >> $(KEYFILE)
	@chmod 600 $(KEYFILE)
	@echo "[+] generated $(KEYFILE) ($$(wc -c < $(KEYFILE) | tr -d ' ') bytes hex)"
	@echo "    keep this file private. add to 1Password / backup to a safe."

$(KEYFILE):
	@echo "[!] $(KEYFILE) missing. run: make keygen"
	@exit 1

pack: $(KEYFILE)
	@echo "[*] encrypting source-assets -> assets/*.dat"
	@rm -rf assets
	@ABYSS_KEY_HEX=$$(cat $(KEYFILE)) go run pack_assets.go
	@echo ""

build: $(KEYFILE)
	@echo "[*] obfuscated cross-build for windows/amd64"
	@mkdir -p built
	@KEY=$$(cat $(KEYFILE)); \
	 GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GARBLE) -literals -tiny build \
		-ldflags "-s -w -X main.keyHex=$$KEY" \
		-o $(UNPACKED) .
	@echo "    pre-upx: $$(ls -la $(UNPACKED) | awk '{print $$5}') bytes"
	@echo ""

upx:
	@echo "[*] UPX --best --lzma pack"
	@cp $(UNPACKED) $(OUT)
	@upx --best --lzma $(OUT) >/dev/null 2>&1 || (echo "[!] UPX pack failed; shipping unpacked"; cp $(UNPACKED) $(OUT))
	@echo "    post-upx: $$(ls -la $(OUT) | awk '{print $$5}') bytes"
	@echo ""

verify:
	@echo "[*] string-leakage audit"
	@python3 -c "import sys; \
d = open('$(OUT)','rb').read(); \
leaks = [n for n in [b'ABYSS v1', b'TosPerm', b'TOS PERM', b'Abyss Spoofer.exe', b'spoof.ini', b'MachineGuid', b'masterKey', b'subKeys', b'runSpoofer', b'ida64', b'x64dbg'] if d.count(n) > 0]; \
print('    OK - no sensitive strings visible') if not leaks else (print('    LEAK:', leaks) or sys.exit(1))"

clean:
	@rm -rf assets built
	@echo "[*] cleaned."
