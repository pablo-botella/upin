//go:build !windows

package upin

import "errors"

// ListCertsInStore lists the certificates of a Windows certificate store.
// This function is Windows-only; it returns an error on other platforms.
func ListCertsInStore(location StoreLocation, store string) (*CertList, error) {
	return nil, errors.New("the certificate store is only available on Windows")
}
