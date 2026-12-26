package upin

import (
	"crypto/x509"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"syscall"
	"unsafe"
)

// What the syscall package does not have, from wincrypt.h.
const (
	certStoreProvSystemW      = 10
	certStoreOpenExistingFlag = 0x00004000
	certStoreReadOnlyFlag     = 0x00008000
	certSystemStoreUser       = 1 << 16
	certSystemStoreMachine    = 2 << 16
	certEncoding              = 0x00010001 // X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
	certFindHasPrivateKey     = 21 << 16
	cryptENotFound            = syscall.Errno(0x80092004)
)

var (
	crypt32             = syscall.NewLazyDLL("crypt32.dll")
	procFindCertificate = crypt32.NewProc("CertFindCertificateInStore")
)

// ListCertsInStore lists the certificates of a Windows certificate store,
// such as "My", "Root", "CA" or "TrustedPeople". It only reads. HasKey says
// that the store knows a private key for the certificate, not that it can
// be exported. The stores of the user also show what the machine has in its
// own, except "My".
//
// A store that does not exist is an error. This function is Windows-only;
// it returns an error on other platforms.
func ListCertsInStore(location StoreLocation, store string) (*CertList, error) {
	return listStore(location, store, "store:"+location.String()+"/"+store)
}

// openStore opens a store of the system to read it. The caller closes it.
func openStore(location StoreLocation, store string) (syscall.Handle, error) {
	if store == "" {
		return 0, errors.New("the name of the store is required")
	}
	name, err := syscall.UTF16PtrFromString(store)
	if err != nil {
		return 0, err
	}
	flags := uint32(certStoreReadOnlyFlag | certStoreOpenExistingFlag | certSystemStoreUser)
	if location == StoreLocalMachine {
		flags = certStoreReadOnlyFlag | certStoreOpenExistingFlag | certSystemStoreMachine
	}
	h, err := syscall.CertOpenStore(certStoreProvSystemW, 0, 0, flags, uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	if err != nil {
		return 0, fmt.Errorf("opening the store %s/%s: %w", location, store, err)
	}
	return h, nil
}

func listStore(location StoreLocation, store, source string) (*CertList, error) {
	h, err := openStore(location, store)
	if err != nil {
		return nil, err
	}
	defer syscall.CertCloseStore(h, 0)

	withKey, err := certsWithKey(h)
	if err != nil {
		return nil, fmt.Errorf("reading the store %s/%s: %w", location, store, err)
	}
	list := &CertList{}
	var ctx *syscall.CertContext
	for index := 0; ; index++ {
		// Each call frees the context of the one before.
		ctx, err = syscall.CertEnumCertificatesInStore(h, ctx)
		if ctx == nil {
			if err != nil && !errors.Is(err, cryptENotFound) && !errors.Is(err, syscall.ERROR_NO_MORE_FILES) {
				return nil, fmt.Errorf("reading the store %s/%s: %w", location, store, err)
			}
			return list, nil
		}
		raw := rawOfContext(ctx)
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			err = fmt.Errorf("certificate %d of the store: %w", index+1, err)
			list.Skipped = append(list.Skipped, CertSkipped{source, err})
			continue
		}
		list.Entries = append(list.Entries, CertEntry{
			Cert: cert, Source: source, Index: index, HasKey: withKey[string(raw)],
		})
	}
}

// certsWithKey returns the certificates of the store that have a private key.
func certsWithKey(store syscall.Handle) (map[string]bool, error) {
	found := map[string]bool{}
	var ctx *syscall.CertContext
	for {
		r, _, err := procFindCertificate.Call(uintptr(store), certEncoding, 0,
			certFindHasPrivateKey, 0, uintptr(unsafe.Pointer(ctx)))
		if r == 0 {
			if !errors.Is(err, cryptENotFound) {
				return nil, err
			}
			return found, nil
		}
		ctx = *(**syscall.CertContext)(unsafe.Pointer(&r))
		found[string(rawOfContext(ctx))] = true
	}
}

// rawOfContext copies the certificate out of memory that Windows owns.
func rawOfContext(ctx *syscall.CertContext) []byte {
	return slices.Clone(unsafe.Slice(ctx.EncodedCert, ctx.Length))
}

// listSystemRoots: the machine goes first, since the user also sees what
// the machine has.
func listSystemRoots() (*CertList, error) {
	list := &CertList{}
	for _, location := range []StoreLocation{StoreLocalMachine, StoreCurrentUser} {
		found, err := listStore(location, "Root", "system:"+location.String())
		if err != nil {
			return nil, err
		}
		list.Entries = append(list.Entries, found.Entries...)
		list.Skipped = append(list.Skipped, found.Skipped...)
	}
	return list, nil
}
