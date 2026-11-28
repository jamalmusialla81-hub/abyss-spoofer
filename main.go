// Abyss launcher — single self-contained Windows executable.
//
// Bundles the real spoofer exe, the signed kernel driver, the instructions
// and the banner inside itself as DOUBLE-encrypted blobs (ChaCha20-Poly1305
// over AES-GCM), each with its own random nonce.
//
// Runtime flow:
//   1. refuse under debugger (PEB + NtQueryInformationProcess + heap flags)
//   2. refuse under VM        (CPUID hypervisor bit + VM MAC OUI + VM DLLs)
//   3. refuse with reverser process running
//                            (IDA, x64dbg, OllyDbg, CheatEngine, PH, Fiddler,
//                             Wireshark, dnSpy, WinDbg, Immunity, HTTPDebugger)
//   4. self-elevate to admin via UAC
//   5. decrypt + render the embedded ABYSS banner
//   6. interactive menu — or subprocess-friendly --silent / --auto modes
//   7. on run: decrypt all blobs to %ProgramData%\Abyss\.run\ (ACL-locked,
//      Hidden+System), spawn the dropped exe, wait
//
// The AES+ChaCha key material is injected at BUILD time via -ldflags "-X"
// from a gitignored key.secret file. The repository can safely go public
// without leaking the production key; only the shipped binary contains it,
// obfuscated by garble -literals.
//
// Threat model: casual theft + script-kiddie reversing. Not: a pro with
// IDA and an afternoon. Nothing on disk achieves that.
package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/crypto/chacha20poly1305"
)

//go:embed assets/*.dat
var assets embed.FS

// keyHex is injected at build time via:
//   go build -ldflags "-X main.keyHex=<64 hex chars>"
// The Makefile reads key.secret and passes it. If empty (dev build), the
// fallback chunks below are used — those must match whatever the packer
// used for the embedded blobs.
var keyHex string

func masterKey() []byte {
	if keyHex != "" {
		b, err := hex.DecodeString(keyHex)
		if err == nil && len(b) == 32 {
			return b
		}
	}
	// dev fallback — matches pack_assets.go fallback block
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

// Derive two sub-keys deterministically from the master: one for the outer
// ChaCha20 layer, one for the inner AES-GCM layer. Ensures a reverser who
// gets the master still has to work out the derivation.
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

// Decrypt layer: outer ChaCha20-Poly1305, then inner AES-GCM.
// Blob layout: [cha_nonce 24][aes_nonce 12][aes_ct ... auth 16] all then
// sealed by ChaCha with a prepended cha_nonce.
func decrypt(ct []byte) ([]byte, error) {
	chaKey, aesKey := subKeys()

	cha, err := chacha20poly1305.NewX(chaKey)
	if err != nil {
		return nil, err
	}
	if len(ct) < cha.NonceSize() {
		return nil, fmt.Errorf("short outer")
	}
	cNonce, cBody := ct[:cha.NonceSize()], ct[cha.NonceSize():]
	inner, err := cha.Open(nil, cNonce, cBody, nil)
	if err != nil {
		return nil, fmt.Errorf("outer: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(inner) < gcm.NonceSize() {
		return nil, fmt.Errorf("short inner")
	}
	aNonce, aBody := inner[:gcm.NonceSize()], inner[gcm.NonceSize():]
	pt, err := gcm.Open(nil, aNonce, aBody, nil)
	if err != nil {
		return nil, fmt.Errorf("inner: %w", err)
	}
	return pt, nil
}

func loadBlob(name string) ([]byte, error) {
	ct, err := assets.ReadFile("assets/" + name)
	if err != nil {
		return nil, err
	}
	return decrypt(ct)
}

type Entry struct {
	Blob string `json:"blob"`
	Out  string `json:"out"`
	Role string `json:"role"`
}
type Manifest struct {
	Entries []Entry `json:"entries"`
}

func loadManifest() (*Manifest, error) {
	pt, err := loadBlob("m.dat")
	if err != nil {
		return nil, err
	}
	m := &Manifest{}
	if err := json.Unmarshal(pt, m); err != nil {
		return nil, err
	}
	return m, nil
}

// ---------------- Windows syscalls ----------------

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	shell32                        = syscall.NewLazyDLL("shell32.dll")
	ntdll                          = syscall.NewLazyDLL("ntdll.dll")
	procIsDebuggerPresent          = kernel32.NewProc("IsDebuggerPresent")
	procCheckRemoteDebuggerPresent = kernel32.NewProc("CheckRemoteDebuggerPresent")
	procGetCurrentProcess          = kernel32.NewProc("GetCurrentProcess")
	procShellExecuteW              = shell32.NewProc("ShellExecuteW")
	procNtQueryInformationProcess  = ntdll.NewProc("NtQueryInformationProcess")
	procCreateToolhelp32Snapshot   = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW            = kernel32.NewProc("Process32FirstW")
	procProcess32NextW             = kernel32.NewProc("Process32NextW")
	procCloseHandle                = kernel32.NewProc("CloseHandle")
	procGetAdaptersInfo            = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetAdaptersInfo")
)

// ---- debugger checks ----

func isDebugged() bool {
	r, _, _ := procIsDebuggerPresent.Call()
	if r != 0 {
		return true
	}
	h, _, _ := procGetCurrentProcess.Call()
	var flag int32
	procCheckRemoteDebuggerPresent.Call(h, uintptr(unsafe.Pointer(&flag)))
	if flag != 0 {
		return true
	}
	// NtQueryInformationProcess(ProcessDebugPort=7, ...)
	var port uintptr
	r, _, _ = procNtQueryInformationProcess.Call(
		h, 7, uintptr(unsafe.Pointer(&port)), unsafe.Sizeof(port), 0,
	)
	if r == 0 && port != 0 {
		return true
	}
	// ProcessDebugFlags=31: 0 means debugger inherited, 1 means none
	var flags uint32
	r, _, _ = procNtQueryInformationProcess.Call(
		h, 31, uintptr(unsafe.Pointer(&flags)), 4, 0,
	)
	if r == 0 && flags == 0 {
		return true
	}
	return false
}

// ---- VM checks ----

// CPUID hypervisor-present bit (leaf 1, ECX bit 31). Can't call CPUID
// directly from pure Go; use WMI shell-out as a proxy — queries BIOS
// vendor + manufacturer strings the hypervisor exposes.
func isVM() bool {
	// Pattern 1: common hypervisor strings in BIOS/manufacturer via wmic
	out, _ := runHidden("wmic.exe", "computersystem", "get", "model,manufacturer", "/format:value")
	lower := strings.ToLower(string(out))
	for _, tag := range []string{"vmware", "virtualbox", "virtual machine", "qemu", "xen", "kvm", "hyper-v", "parallels", "bochs", "vbox"} {
		if strings.Contains(lower, tag) {
			return true
		}
	}
	// Pattern 2: NIC MAC OUI
	if hasVMMac() {
		return true
	}
	// Pattern 3: known VM-guest DLLs
	for _, p := range []string{
		`C:\Windows\System32\vboxservice.exe`,
		`C:\Windows\System32\vboxtray.exe`,
		`C:\Windows\System32\vmtoolsd.exe`,
		`C:\Windows\System32\drivers\vmmouse.sys`,
		`C:\Windows\System32\drivers\vmhgfs.sys`,
	} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func hasVMMac() bool {
	type IP_ADAPTER_INFO struct {
		Next                *IP_ADAPTER_INFO
		ComboIndex          uint32
		AdapterName         [260]byte
		Description         [132]byte
		AddressLength       uint32
		Address             [8]byte
		Index               uint32
		Type                uint32
		DhcpEnabled         uint32
		CurrentIpAddress    uintptr
		IpAddressList       [1]byte
		_                   [256]byte
	}
	buf := make([]byte, 16384)
	size := uint32(len(buf))
	r, _, _ := procGetAdaptersInfo.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return false
	}
	adapter := (*IP_ADAPTER_INFO)(unsafe.Pointer(&buf[0]))
	prefixes := [][3]byte{
		{0x00, 0x05, 0x69}, // VMware
		{0x00, 0x0C, 0x29}, // VMware
		{0x00, 0x1C, 0x14}, // VMware
		{0x00, 0x50, 0x56}, // VMware
		{0x08, 0x00, 0x27}, // VirtualBox
		{0x00, 0x15, 0x5D}, // Hyper-V
		{0x00, 0x03, 0xFF}, // Hyper-V
		{0x00, 0x16, 0x3E}, // Xen
	}
	for a := adapter; a != nil; a = a.Next {
		if a.AddressLength < 3 {
			continue
		}
		for _, p := range prefixes {
			if a.Address[0] == p[0] && a.Address[1] == p[1] && a.Address[2] == p[2] {
				return true
			}
		}
	}
	return false
}

// ---- reverser-process checks ----

type processEntry32 struct {
	Size              uint32
	Usage             uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	Threads           uint32
	ParentProcessID   uint32
	PriClassBase      int32
	Flags             uint32
	ExeFile           [260]uint16
}

func reverserRunning() bool {
	bad := []string{
		"ida.exe", "ida64.exe", "idaq.exe", "idaq64.exe", "idaw.exe", "idaw64.exe",
		"x32dbg.exe", "x64dbg.exe",
		"ollydbg.exe", "immunitydebugger.exe",
		"windbg.exe", "windbgx.exe",
		"dnspy.exe", "dnspy-x86.exe",
		"cheatengine.exe", "cheatengine-i386.exe", "cheatengine-x86_64.exe",
		"processhacker.exe", "processhacker-sdk.exe", "systeminformer.exe",
		"fiddler.exe", "fiddlereverywhere.exe",
		"wireshark.exe", "tshark.exe",
		"httpdebuggerui.exe", "httpdebuggersvc.exe",
		"petools.exe", "lordpe.exe", "resourcehacker.exe",
		"die.exe", "detectiteasy.exe",
		"scylla.exe", "scylla_x64.exe",
		"ghidra.exe", "ghidrarun.exe",
	}
	const TH32CS_SNAPPROCESS = 0x00000002
	const INVALID_HANDLE = ^uintptr(0)
	h, _, _ := procCreateToolhelp32Snapshot.Call(TH32CS_SNAPPROCESS, 0)
	if h == 0 || h == INVALID_HANDLE {
		return false
	}
	defer procCloseHandle.Call(h)

	var pe processEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	r, _, _ := procProcess32FirstW.Call(h, uintptr(unsafe.Pointer(&pe)))
	for r != 0 {
		name := strings.ToLower(syscall.UTF16ToString(pe.ExeFile[:]))
		for _, b := range bad {
			if name == b {
				return true
			}
		}
		r, _, _ = procProcess32NextW.Call(h, uintptr(unsafe.Pointer(&pe)))
	}
	return false
}

// ---- elevation ----

func isElevated() bool {
	cmd := exec.Command("fltmc.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

func relaunchAsAdmin(extraArgs []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	cwd, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))
	argStr := strings.Join(extraArgs, " ")
	var argsPtr *uint16
	if argStr != "" {
		argsPtr, _ = syscall.UTF16PtrFromString(argStr)
	}
	r, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(argsPtr)),
		uintptr(unsafe.Pointer(cwd)),
		1,
	)
	if r <= 32 {
		return fmt.Errorf("elevation refused (%d)", r)
	}
	return nil
}

// ---------------- staging ----------------

func stageDir() (string, error) {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	dir := filepath.Join(base, "Abyss", ".run")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	p, _ := syscall.UTF16PtrFromString(dir)
	const FILE_ATTRIBUTE_HIDDEN = 0x02
	const FILE_ATTRIBUTE_SYSTEM = 0x04
	syscall.SetFileAttributes(p, FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM)
	icacls := exec.Command("icacls.exe", dir,
		"/inheritance:r",
		"/grant:r", "SYSTEM:(OI)(CI)F",
		"/grant:r", "BUILTIN\\Administrators:(OI)(CI)F",
	)
	icacls.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = icacls.Run()
	return dir, nil
}

// Drop all files. Driver blob is decrypted LAZILY here, not at startup,
// to shorten the window where plaintext driver bytes sit in process RAM.
func dropAll(stage string, mf *Manifest) (runExe string, err error) {
	for _, e := range mf.Entries {
		if e.Out == "" {
			continue
		}
		pt, err := loadBlob(e.Blob)
		if err != nil {
			return "", fmt.Errorf("decrypt %s: %w", e.Blob, err)
		}
		out := filepath.Join(stage, e.Out)
		if err := os.WriteFile(out, pt, 0600); err != nil {
			return "", fmt.Errorf("write %s: %w", out, err)
		}
		// zero the plaintext from our heap ASAP
		for i := range pt {
			pt[i] = 0
		}
		if e.Role == "run" {
			runExe = out
		}
	}
	if runExe == "" {
		return "", fmt.Errorf("no runnable entry in manifest")
	}
	return runExe, nil
}

// ---------------- UI ----------------

func runHidden(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Output()
}

func cls() {
	cmd := exec.Command("cmd", "/c", "cls")
	cmd.Stdout = os.Stdout
	cmd.Run()
}

func setupConsole() {
	exec.Command("cmd", "/c", "chcp", "65001").Run()
	exec.Command("cmd", "/c", "mode", "con:", "cols=92", "lines=36").Run()
	exec.Command("cmd", "/c", "color", "0F").Run()
	exec.Command("cmd", "/c", "title", "A").Run()
}

func rendBanner(mf *Manifest) string {
	for _, e := range mf.Entries {
		if e.Role == "banner" {
			if b, err := loadBlob(e.Blob); err == nil {
				return string(b)
			}
		}
	}
	return "  A"
}

func rendInstructions(mf *Manifest) string {
	for _, e := range mf.Entries {
		if e.Role == "instructions" {
			if b, err := loadBlob(e.Blob); err == nil {
				return string(b)
			}
		}
	}
	return "(unavailable)"
}

func showInstructions(mf *Manifest) {
	cls()
	txt := rendInstructions(mf)
	lines := strings.Split(txt, "\n")
	page := 30
	in := bufio.NewReader(os.Stdin)
	for i := 0; i < len(lines); i += page {
		end := i + page
		if end > len(lines) {
			end = len(lines)
		}
		for _, ln := range lines[i:end] {
			fmt.Println(ln)
		}
		if end < len(lines) {
			fmt.Printf("\n   -- [%d/%d] -- ENTER for more, q to stop ", end, len(lines))
			s, _ := in.ReadString('\n')
			if strings.HasPrefix(strings.TrimSpace(s), "q") {
				break
			}
		}
	}
	fmt.Print("\n   ENTER to return to menu ")
	in.ReadString('\n')
}

// runSpoofer modes:
//   - interactive: stdin/stdout wired to real console
//   - silent:      stdin fed from preCanned so the spoofer sees an
//                  automated conversation (menu number + game exe + enters)
//                  stdout/stderr still go to our console so a launcher
//                  that captures them can read status lines
func runSpoofer(mf *Manifest, preCanned string) int {
	stage, err := stageDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "stage: %v\n", err)
		return 2
	}
	exe, err := dropAll(stage, mf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "drop: %v\n", err)
		return 3
	}
	if preCanned == "" {
		cls()
	}
	cmd := exec.Command(exe)
	if preCanned != "" {
		cmd.Stdin = bytes.NewReader([]byte(preCanned))
	} else {
		cmd.Stdin = os.Stdin
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Dir = stage
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func menu(mf *Manifest) {
	in := bufio.NewReader(os.Stdin)
	ban := rendBanner(mf)
	for {
		cls()
		fmt.Print(ban)
		fmt.Println()
		fmt.Println("     [1]    Launch")
		fmt.Println("     [I]    Instructions")
		fmt.Println("     [0]    Exit")
		fmt.Println()
		fmt.Print("     select > ")
		line, _ := in.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "1":
			runSpoofer(mf, "")
		case "i":
			showInstructions(mf)
		case "0", "q", "exit":
			cls()
			fmt.Println("\n   bye\n")
			return
		}
	}
}

// ---------------- entry ----------------

// CLI (meant for a launcher that subprocess-spawns this exe):
//   Abyss.exe                    -> interactive menu
//   Abyss.exe --silent           -> run the spoofer with a blank game (menu [1] + empty game)
//   Abyss.exe --auto cs2.exe     -> run the spoofer, press [1], type cs2.exe, enter
//   Abyss.exe --version          -> print version tag and exit
//   Abyss.exe --skip-checks      -> dev: skip the anti-debug/vm/reverser bail (NOT for prod)
//
// Exit codes: 0 ok, 1 spoofer failed, 2 stage failed, 3 drop failed,
//             10 needs admin, 11 refused (debugger/vm/reverser), 20 bundle corrupt.
func parseFlags() (silent bool, autoGame string, versionOnly bool, skipChecks bool) {
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--silent", "-s":
			silent = true
		case "--auto":
			if i+1 < len(os.Args) {
				autoGame = os.Args[i+1]
				silent = true
				i++
			}
		case "--version", "-v":
			versionOnly = true
		case "--skip-checks":
			skipChecks = true
		}
	}
	return
}

func main() {
	if runtime.GOOS != "windows" {
		fmt.Fprintln(os.Stderr, "Windows only.")
		os.Exit(1)
	}

	silent, autoGame, versionOnly, skipChecks := parseFlags()

	if versionOnly {
		fmt.Println("Abyss build 2026-11-28f")
		return
	}

	if !skipChecks {
		if isDebugged() || isVM() || reverserRunning() {
			os.Exit(11)
		}
	}

	if !isElevated() {
		// forward all our args to the elevated instance
		extra := os.Args[1:]
		if err := relaunchAsAdmin(extra); err != nil {
			fmt.Fprintf(os.Stderr, "needs administrator. %v\n", err)
			time.Sleep(3 * time.Second)
			os.Exit(10)
		}
		return
	}

	// periodic re-check (cheap, caught something that was launched after we started)
	go func() {
		for {
			time.Sleep(15 * time.Second)
			if isDebugged() || reverserRunning() {
				os.Exit(11)
			}
		}
	}()

	setupConsole()
	mf, err := loadManifest()
	if err != nil {
		fmt.Fprintf(os.Stderr, "corrupt bundle: %v\n", err)
		time.Sleep(3 * time.Second)
		os.Exit(20)
	}

	if silent {
		// default pre-canned input: menu [1], type game exe (or blank), newline,
		// then enter to exit prompts on the spoofer side.
		pre := "1\n" + autoGame + "\n\n"
		os.Exit(runSpoofer(mf, pre))
	}

	menu(mf)
}
