package upin

import (
	"path/filepath"
	"testing"
	"time"
)

func TestListSystemRoots(t *testing.T) {
	list, err := ListSystemRoots()
	if err != nil {
		t.Skip(err) // a minimal system may have none
	}
	if len(list.Entries) == 0 {
		t.Fatal("no roots")
	}
	seen := map[string]bool{}
	trusted := false
	for _, e := range list.Entries {
		if seen[e.Fingerprint()] {
			t.Errorf("repeated: %s", e.Cert.Subject)
		}
		seen[e.Fingerprint()] = true
		if !trusted && time.Now().Before(e.Cert.NotAfter) {
			w, err := CheckCert(e.Cert, CertCheck{SystemTrust: true, Margin: 1})
			trusted = err == nil && len(w) == 0
		}
	}
	if !trusted {
		t.Error("the system trusts none of its roots")
	}
}

func TestListRootFiles(t *testing.T) {
	a, b, c := issueT(t, "A", nil, asCA), issueT(t, "B", nil, asCA), issueT(t, "C", nil, asCA)
	dir, hashed := t.TempDir(), t.TempDir()
	first := writeT(t, dir, "first.pem", certPEM(a.cert), certPEM(b.cert))
	second := writeT(t, dir, "second.pem", certPEM(c.cert))
	writeT(t, hashed, "b.pem", certPEM(b.cert))
	writeT(t, hashed, "c.pem", certPEM(c.cert))
	missing := filepath.Join(dir, "missing")

	list, err := listRootFiles([]string{missing, first, second}, []string{missing, hashed})
	if err != nil {
		t.Fatal(err)
	}
	list.unique()
	var got []string
	for _, e := range list.Entries {
		got = append(got, e.Cert.Subject.CommonName+" "+e.Source)
	}
	want := []string{"A system:" + first, "B system:" + first, "C system:" + filepath.Join(hashed, "c.pem")}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("got %q, want %q", got, want)
	}
	if _, err := listRootFiles([]string{missing}, []string{missing}); err == nil {
		t.Error("nothing to read gives no error")
	}
}
