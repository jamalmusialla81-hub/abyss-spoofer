# Abyss Spoofer — single-file launcher build.
#
# Produces built/Abyss.exe: a garbled + UPX-packed Windows x64 console exe
# that embeds the rebranded spoofer, its signed kernel driver, the
# instructions and the banner as AES-GCM encrypted blobs.
#
# Requirements:
#   - Go 1.22+        (`brew install go`)
#   - UPX              (`brew install upx`)
#   - garble           (`go install mvdan.cc/garble@latest`)
#
# Targets:
#   make              -> clean + pack + build + upx -> built/Abyss.exe
#   make pack         -> encrypt source-assets/* into assets/*.dat
#   make build        -> garble cross-compile for windows/amd64
#   make upx          -> UPX --best --lzma pack
#   make clean        -> remove generated files

GOPATH_BIN := $(shell go env GOPATH)/bin
GARBLE     := $(GOPATH_BIN)/garble

OUT        := built/Abyss.exe
UNPACKED   := built/Abyss.unpacked.exe

.PHONY: all pack build upx clean verify

all: clean pack build upx verify
	@echo ""
	@echo "[+] done. ship: $(OUT)"
	@ls -la $(OUT)

pack:
	@echo "[*] encrypting source-assets -> assets/*.dat"
	@rm -rf assets
	@go run pack_assets.go
	@echo ""

build:
	@echo "[*] obfuscated cross-build for windows/amd64"
	@mkdir -p built
	@GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GARBLE) -literals -tiny build \
		-ldflags "-s -w" \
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
	@python3 -c "d=open('$(OUT)','rb').read(); \
import sys; \
leaks=[n for n in [b'ABYSS v1', b'TosPerm', b'TOS PERM', b'Abyss Spoofer.exe', b'spoof.ini', b'MachineGuid'] if d.count(n)>0]; \
print('    OK - no sensitive strings visible') if not leaks else (print('    LEAK:', leaks) or sys.exit(1))"

clean:
	@rm -rf assets built
	@echo "[*] cleaned."
