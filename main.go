// Abyss launcher — single self-contained Windows executable.
//
// Bundles the real spoofer exe, the signed kernel driver, the instructions
// and the banner inside itself as AES-GCM encrypted blobs. On launch:
//
//   * self-elevates to admin via UAC
//   * refuses to run under a debugger
//   * clears the console and draws the embedded ABYSS banner
//   * offers a tiny menu: run, show instructions, exit
//   * on run: decrypts the blobs to an ACL-locked, Hidden+System dir under
//     %ProgramData%\Abyss\.run, spawns the real exe in-place (admin token
//     inherited), waits. Files PERSIST across invocations because the
//     spoofer installs a Windows service whose ImagePath points at the
//     dropped exe; wiping would break boot-time re-apply.
//
// Threat model: casual theft (a user who grabs files out of the shipping
// folder, or extracts the bundled driver without being admin on the target
// machine). Not: an admin on the machine who wants the files (ACLs grant
// them access by definition), nor a reverser with IDA + an afternoon.
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"embed"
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
)

//go:embed assets/*.dat
var assets embed.FS

// Must match pack_assets.go exactly.
func masterKey() []byte {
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

func decrypt(key, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ct) < ns {
		return nil, fmt.Errorf("short blob")
	}
	nonce, body := ct[:ns], ct[ns:]
	return gcm.Open(nil, nonce, body, nil)
}

func loadBlob(name string) ([]byte, error) {
	ct, err := assets.ReadFile("assets/" + name)
	if err != nil {
		return nil, err
	}
	return decrypt(masterKey(), ct)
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
	procIsDebuggerPresent          = kernel32.NewProc("IsDebuggerPresent")
	procCheckRemoteDebuggerPresent = kernel32.NewProc("CheckRemoteDebuggerPresent")
	procGetCurrentProcess          = kernel32.NewProc("GetCurrentProcess")
	procShellExecuteW              = shell32.NewProc("ShellExecuteW")
)

func isDebugged() bool {
	r, _, _ := procIsDebuggerPresent.Call()
	if r != 0 {
		return true
	}
	h, _, _ := procGetCurrentProcess.Call()
	var flag int32
	procCheckRemoteDebuggerPresent.Call(h, uintptr(unsafe.Pointer(&flag)))
	return flag != 0
}

func isElevated() bool {
	cmd := exec.Command("fltmc.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

func relaunchAsAdmin() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	cwd, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))
	var params *uint16
	r, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(cwd)),
		1, // SW_SHOWNORMAL
	)
	if r <= 32 {
		return fmt.Errorf("elevation refused (code %d)", r)
	}
	return nil
}

// ---------------- staging ----------------

func stageDir() (string, error) {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	// deliberately plain name — spoofer internally expects to live under a
	// known path (its exe already references C:\ProgramData\Abyss for its
	// own spoof.ini / spoof.smbios data), and the drop dir for the exe+sys
	// pair must sit next to each other because the spoofer searches its
	// own folder for the .sys sibling.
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

func dropAll(stage string, mf *Manifest) (runExe string, err error) {
	for _, e := range mf.Entries {
		if e.Out == "" {
			continue // in-memory only (banner / instructions)
		}
		pt, err := loadBlob(e.Blob)
		if err != nil {
			return "", fmt.Errorf("decrypt %s: %w", e.Blob, err)
		}
		out := filepath.Join(stage, e.Out)
		if err := os.WriteFile(out, pt, 0600); err != nil {
			return "", fmt.Errorf("write %s: %w", out, err)
		}
		if e.Role == "run" {
			runExe = out
		}
	}
	if runExe == "" {
		return "", fmt.Errorf("manifest has no runnable entry")
	}
	return runExe, nil
}

// NB: files are NOT wiped after the spoofer exits. The spoofer installs a
// persistent Windows service whose ImagePath points at the dropped exe, and
// deleting the exe between launcher invocations would break boot-time
// re-apply. The protection shifts to: (a) the bundle is AES-GCM encrypted
// inside the launcher, (b) the drop dir has its ACLs stripped to
// SYSTEM+Administrators only, and (c) the folder is marked
// Hidden+System. Casual non-admin users cannot read it; admins on the
// machine can, as they always could.

// ---------------- UI ----------------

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

func banner(mf *Manifest) string {
	for _, e := range mf.Entries {
		if e.Role == "banner" {
			if b, err := loadBlob(e.Blob); err == nil {
				return string(b)
			}
		}
	}
	return "  A"
}

func instructions(mf *Manifest) string {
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
	txt := instructions(mf)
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

func runSpoofer(mf *Manifest) {
	stage, err := stageDir()
	if err != nil {
		fmt.Printf("\n   [!] stage failed: %v\n", err)
		time.Sleep(3 * time.Second)
		return
	}
	exe, err := dropAll(stage, mf)
	if err != nil {
		fmt.Printf("\n   [!] drop failed: %v\n", err)
		time.Sleep(3 * time.Second)
		return
	}

	cls()
	cmd := exec.Command(exe)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Dir = stage
	_ = cmd.Run()
}

func menu(mf *Manifest) {
	in := bufio.NewReader(os.Stdin)
	ban := banner(mf)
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
		line = strings.ToLower(strings.TrimSpace(line))
		switch line {
		case "1":
			runSpoofer(mf)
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

func main() {
	if runtime.GOOS != "windows" {
		fmt.Fprintln(os.Stderr, "Windows only.")
		os.Exit(1)
	}

	if isDebugged() {
		os.Exit(0)
	}

	if !isElevated() {
		if err := relaunchAsAdmin(); err != nil {
			fmt.Fprintf(os.Stderr, "\n   needs administrator. %v\n", err)
			time.Sleep(3 * time.Second)
			os.Exit(1)
		}
		return
	}

	setupConsole()
	mf, err := loadManifest()
	if err != nil {
		fmt.Fprintf(os.Stderr, "   [!] corrupt bundle: %v\n", err)
		time.Sleep(3 * time.Second)
		os.Exit(1)
	}
	menu(mf)
}
