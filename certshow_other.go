//go:build !windows

package upin

import "errors"

// ShowCertInStore is Windows-only: here it returns an error.
func ShowCertInStore(location StoreLocation, store, thumbprint string) error {
	return errors.New("the Windows certificate store is only available on Windows")
}
