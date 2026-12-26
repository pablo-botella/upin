package upin

import (
	"errors"
	"strings"
	"testing"
	"unsafe"
)

// The stores are only read.
func TestListCertsInStore(t *testing.T) {
	for _, location := range []StoreLocation{StoreCurrentUser, StoreLocalMachine} {
		list, err := ListCertsInStore(location, "Root")
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Entries) == 0 {
			t.Errorf("%s/Root is empty", location)
		}
		for _, e := range list.Entries {
			if e.Cert == nil || e.Source != "store:"+location.String()+"/Root" {
				t.Fatalf("bad entry: %+v", e)
			}
		}
		if _, err := ListCertsInStore(location, "My"); err != nil {
			t.Error(err)
		}
	}
	if _, err := ListCertsInStore(StoreCurrentUser, "upin-no-such-store"); err == nil {
		t.Error("a store that does not exist gives no error")
	}
	if _, err := ListCertsInStore(StoreCurrentUser, ""); err == nil {
		t.Error("a store without a name gives no error")
	}
}

// The size Windows expects, which it checks before anything else.
func TestShellExecuteInfoSize(t *testing.T) {
	want := uintptr(60)
	if unsafe.Sizeof(uintptr(0)) == 8 {
		want = 112
	}
	if got := unsafe.Sizeof(shellExecuteInfo{}); got != want {
		t.Errorf("got %d, want %d", got, want)
	}
}

// The dialog is never opened here: these stop before it.
func TestShowCertInStoreRefuses(t *testing.T) {
	absent := "0000000000000000000000000000000000000000"
	if err := ShowCertInStore(StoreCurrentUser, "My", "not a thumbprint"); !errors.Is(err, ErrInvalidThumbprint) {
		t.Errorf("a bad thumbprint gives %v", err)
	}
	if err := ShowCertInStore(StoreCurrentUser, "upin-no-such-store", absent); err == nil {
		t.Error("a store that does not exist gives no error")
	}
	err := ShowCertInStore(StoreCurrentUser, "My", absent)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("a certificate that is not there gives %v", err)
	}
}

func TestViewCertificateSize(t *testing.T) {
	want := uintptr(72)
	if unsafe.Sizeof(uintptr(0)) == 8 {
		want = 120
	}
	if got := unsafe.Sizeof(viewCertificate{}); got != want {
		t.Errorf("got %d, want %d", got, want)
	}
}
