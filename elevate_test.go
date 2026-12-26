package upin

import (
	"errors"
	"path/filepath"
	"testing"
)

// Without privileges the trust store is refused before anything runs. An
// elevated run is skipped: it would change the trust store for real.
func TestTrustStoreNotElevated(t *testing.T) {
	if IsElevated() {
		t.Skip("elevated: this would change the system trust store")
	}
	files, err := CreateCA(CAOptions{Dir: t.TempDir(), CommonName: "Test CA"})
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallCATrustStore(files.Cert); !errors.Is(err, ErrNotElevated) {
		t.Errorf("install: got %v, want ErrNotElevated", err)
	}
	if err := RemoveCATrustStore(files.Cert); !errors.Is(err, ErrNotElevated) {
		t.Errorf("remove: got %v, want ErrNotElevated", err)
	}
}

// A missing file is reported as such, whatever the privileges.
func TestTrustStoreMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.crt")
	if err := InstallCATrustStore(missing); err == nil || errors.Is(err, ErrNotElevated) {
		t.Errorf("install: got %v, want a missing file error", err)
	}
	if err := RemoveCATrustStore(missing); err == nil || errors.Is(err, ErrNotElevated) {
		t.Errorf("remove: got %v, want a missing file error", err)
	}
}
