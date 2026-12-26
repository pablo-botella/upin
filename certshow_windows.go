package upin

import (
	"crypto/sha1"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// From cryptuiapi.h.
const (
	cryptuiDisableEditProperties = 0x0004
	cryptuiDisableAddToStore     = 0x0010
)

var (
	cryptui                 = syscall.NewLazyDLL("cryptui.dll")
	procViewCertificate     = cryptui.NewProc("CryptUIDlgViewCertificateW")
	procGetForegroundWindow = syscall.NewLazyDLL("user32.dll").NewProc("GetForegroundWindow")
	procGetWindowProcessId  = syscall.NewLazyDLL("user32.dll").NewProc("GetWindowThreadProcessId")
)

// ownWindow returns the window the user is at, when it is one of this
// program, and 0 otherwise.
func ownWindow() uintptr {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return 0
	}
	var pid uint32
	procGetWindowProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid != uint32(syscall.Getpid()) {
		return 0
	}
	return hwnd
}

// viewCertificate is CRYPTUI_VIEWCERTIFICATE_STRUCTW.
type viewCertificate struct {
	size             uint32
	parent           uintptr
	flags            uint32
	title            *uint16
	cert             *syscall.CertContext
	purposes         uintptr
	purposeCount     uint32
	provider         uintptr
	trustedUsage     int32
	signer           uint32
	certIndex        uint32
	counterSigner    int32
	counterSignerIdx uint32
	storeCount       uint32
	stores           uintptr
	pageCount        uint32
	pages            uintptr
	startPage        uint32
}

// ShowCertInStore opens the dialog Windows has for a certificate, on the
// one of a store with that thumbprint, and returns when the user closes it.
// The dialog shows what the system knows of it: its chain, and whether
// there is a private key for it. When the user is at a window of this
// program, the dialog opens over it and that window waits. It only reads: the store is opened to read
// and the dialog comes without its buttons to install the certificate and
// to edit its properties.
//
// The thumbprint may carry spaces or colons and be in either case; one that
// is not 40 hexadecimal digits is refused with ErrInvalidThumbprint. A
// store that does not exist, or one without that certificate, is an error.
// This function is Windows-only; it returns an error on other platforms.
func ShowCertInStore(location StoreLocation, store, thumbprint string) error {
	thumbprint, err := normalizeThumbprint(thumbprint)
	if err != nil {
		return err
	}
	h, err := openStore(location, store)
	if err != nil {
		return err
	}
	defer syscall.CertCloseStore(h, 0)

	var ctx *syscall.CertContext
	for {
		// Each call frees the context of the one before.
		ctx, err = syscall.CertEnumCertificatesInStore(h, ctx)
		if ctx == nil {
			if err != nil && !errors.Is(err, cryptENotFound) && !errors.Is(err, syscall.ERROR_NO_MORE_FILES) {
				return fmt.Errorf("reading the store %s/%s: %w", location, store, err)
			}
			return fmt.Errorf("certificate %s not found in the store %s/%s", thumbprint, location, store)
		}
		if fmt.Sprintf("%X", sha1.Sum(unsafe.Slice(ctx.EncodedCert, ctx.Length))) == thumbprint {
			break
		}
	}
	defer syscall.CertFreeCertificateContext(ctx)

	// A dialog belongs to the thread that opens it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	view := viewCertificate{
		parent: ownWindow(),
		flags:  cryptuiDisableEditProperties | cryptuiDisableAddToStore,
		cert:   ctx,
	}
	view.size = uint32(unsafe.Sizeof(view))
	var changed int32
	r, _, err := procViewCertificate.Call(uintptr(unsafe.Pointer(&view)), uintptr(unsafe.Pointer(&changed)))
	runtime.KeepAlive(&view)
	// It returns false, with no error, when the user closes it with Cancel.
	if errno, _ := err.(syscall.Errno); r == 0 && errno != 0 && errno != errorCancelled {
		return fmt.Errorf("showing the certificate: %w", err)
	}
	return nil
}
