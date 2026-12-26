package upin

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListCertsInFile(t *testing.T) {
	dir := t.TempDir()
	ca := issueT(t, "CA", nil, asCA)
	leaf := issueT(t, "leaf", ca, nil)
	corrupt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})
	damaged := []byte("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
	crlf := []byte(strings.ReplaceAll(string(certPEM(ca.cert)), "\n", "\r\n"))

	tests := []struct {
		name    string
		path    string
		want    string // "name:index" of each entry, with "+key" when it has it
		skipped int
	}{
		{"several, with text between", writeT(t, dir, "bundle.pem",
			[]byte("leaf first\n"), certPEM(leaf.cert), []byte("\nthen its CA\n"), certPEM(ca.cert)), "leaf:0 CA:1", 0},
		{"DER under any extension", writeT(t, dir, "ca.txt", ca.cert.Raw), "CA:0", 0},
		{"with the key of one", writeT(t, dir, "both.pem",
			keyPEM(t, leaf.key), certPEM(leaf.cert), certPEM(ca.cert)), "leaf:0+key CA:1", 0},
		{"with a key of nobody", writeT(t, dir, "stray.pem",
			certPEM(ca.cert), keyPEM(t, leaf.key)), "CA:0", 0},
		{"byte order mark and CRLF", writeT(t, dir, "bom.pem", []byte{0xEF, 0xBB, 0xBF}, crlf), "CA:0", 0},
		{"one corrupt", writeT(t, dir, "corrupt.pem", corrupt, certPEM(ca.cert)), "CA:1", 1},
		{"one damaged", writeT(t, dir, "damaged.pem", certPEM(ca.cert), damaged), "CA:0", 1},
		{"only a damaged one", writeT(t, dir, "broken.pem", damaged), "", 1},
		{"DER that cannot be read", writeT(t, dir, "odd.der", unreadableDER(t)), "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list, err := ListCertsInFile(tt.path)
			if err != nil {
				t.Fatal(err)
			}
			if got := entriesT(list); got != tt.want {
				t.Errorf("entries %q, want %q", got, tt.want)
			}
			if len(list.Skipped) != tt.skipped {
				t.Errorf("skipped %v, want %d", list.Skipped, tt.skipped)
			}
			for _, e := range list.Entries {
				if e.Source != "file:"+tt.path {
					t.Errorf("source %q", e.Source)
				}
			}
		})
	}
}

func TestListCertsInFileErrors(t *testing.T) {
	dir := t.TempDir()
	key := issueT(t, "x", nil, nil).key
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing":     filepath.Join(dir, "missing.crt"),
		"a folder":    dir,
		"empty":       writeT(t, dir, "empty.crt"),
		"text":        writeT(t, dir, "notes.txt", []byte("not a certificate")),
		"only a key":  writeT(t, dir, "x.key", keyPEM(t, key)),
		"DER request": writeT(t, dir, "x.csr", csr),
	} {
		if list, err := ListCertsInFile(path); err == nil {
			t.Errorf("%s: no error, got %+v", name, list)
		}
	}
	if _, err := ListCertsInFile(writeT(t, dir, "x.bin", pfxShapedDER(t))); !errors.Is(err, ErrNeedsPassword) {
		t.Errorf("PKCS#12: got %v", err)
	}
}

func TestListCertsInDir(t *testing.T) {
	dir := t.TempDir()
	ca := issueT(t, "CA", nil, asCA)
	leaf := issueT(t, "leaf", ca, nil)

	if list, err := ListCertsInDir(dir); err != nil || len(list.Entries)+len(list.Skipped) != 0 {
		t.Fatalf("empty folder: got %+v, %v", list, err)
	}

	writeT(t, dir, "a.crt", certPEM(ca.cert))
	writeT(t, dir, "b.der", leaf.cert.Raw)
	writeT(t, dir, "leaf.key", keyPEM(t, leaf.key))
	writeT(t, dir, "notes.txt", []byte("remember the milk"))
	writeT(t, dir, "big.pem", certPEM(ca.cert), make([]byte, maxCertFileSize))
	writeT(t, dir, "p.bin", pfxShapedDER(t))
	writeT(t, dir, "q.PFX", []byte("told by its extension"))
	writeT(t, dir, "z.der", unreadableDER(t))
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	writeT(t, sub, "c.crt", certPEM(ca.cert))

	list, err := ListCertsInDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := entriesT(list); got != "CA:0 leaf:0" {
		t.Errorf("entries %q", got)
	}
	var skipped []string
	for _, s := range list.Skipped {
		if s.Err == nil {
			t.Errorf("%s skipped without a reason", s.Source)
		}
		skipped = append(skipped, filepath.Base(s.Source))
	}
	if got := strings.Join(skipped, " "); got != "p.bin q.PFX z.der" {
		t.Errorf("skipped %q", got)
	}

	if _, err := ListCertsInDir(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing folder gives no error")
	}
}

// entriesT writes the entries of a list in one line, to compare them.
func entriesT(list *CertList) string {
	var out []string
	for _, e := range list.Entries {
		s := e.Cert.Subject.CommonName + ":" + string(rune('0'+e.Index))
		if e.HasKey {
			s += "+key"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}
