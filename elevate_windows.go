package upin

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// IsElevated reports whether the process runs with administrator
// privileges: an elevated token on Windows, root on other systems. It only
// looks; it never asks for them. An answer the system does not give counts
// as no.
func IsElevated() bool {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer token.Close()

	// TOKEN_ELEVATION is a single DWORD, not zero for an elevated token.
	var elevated, size uint32
	err = syscall.GetTokenInformation(token, syscall.TokenElevation,
		(*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &size)
	return err == nil && elevated != 0
}

// shellExecuteInfo is SHELLEXECUTEINFOW, from shellapi.h.
type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	window     uintptr
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instApp    uintptr
	idList     uintptr
	class      *uint16
	classKey   uintptr
	hotKey     uint32
	icon       uintptr
	process    syscall.Handle
}

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	seeMaskNoUI           = 0x00000400 // no error boxes; the consent prompt still shows
	swHide                = 0
	errorCancelled        = syscall.Errno(1223)
	coinitApartment       = 0x2
)

var (
	procShellExecuteEx = syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteExW")
	ole32              = syscall.NewLazyDLL("ole32.dll")
	procCoInitializeEx = ole32.NewProc("CoInitializeEx")
	procCoUninitialize = ole32.NewProc("CoUninitialize")
)

// RunElevated runs a program with administrator privileges, waits for it
// and returns its exit status. The system asks the user: the consent prompt
// on Windows, sudo on other systems. ErrElevationCancelled says the user
// answered no to the prompt.
//
// On Windows the program starts in the current folder, without a visible
// window, and what it prints does not come back.
func RunElevated(exe string, args ...string) (exitCode int, err error) {
	info := shellExecuteInfo{mask: seeMaskNoCloseProcess | seeMaskNoAsync | seeMaskNoUI, show: swHide}
	info.size = uint32(unsafe.Sizeof(info))

	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	dir, err := os.Getwd()
	if err != nil {
		return 0, err
	}
	for _, s := range []struct {
		to   **uint16
		text string
	}{
		{&info.verb, "runas"}, {&info.file, exe}, {&info.parameters, strings.Join(quoted, " ")}, {&info.directory, dir},
	} {
		if *s.to, err = syscall.UTF16PtrFromString(s.text); err != nil {
			return 0, err
		}
	}

	// The shell may use COM to start the program, and COM goes by thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if hr, _, _ := procCoInitializeEx.Call(0, coinitApartment); int32(hr) >= 0 {
		defer procCoUninitialize.Call()
	}
	ok, _, err := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		if errors.Is(err, errorCancelled) {
			return 0, ErrElevationCancelled
		}
		return 0, fmt.Errorf("running %s elevated: %w", exe, err)
	}
	if info.process == 0 {
		return 0, fmt.Errorf("running %s elevated: the system gave no process to wait for", exe)
	}
	defer syscall.CloseHandle(info.process)
	if _, err := syscall.WaitForSingleObject(info.process, syscall.INFINITE); err != nil {
		return 0, fmt.Errorf("waiting for %s: %w", exe, err)
	}
	var code uint32
	if err := syscall.GetExitCodeProcess(info.process, &code); err != nil {
		return 0, fmt.Errorf("reading the exit status of %s: %w", exe, err)
	}
	return int(code), nil
}
