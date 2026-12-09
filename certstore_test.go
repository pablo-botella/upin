package certkit

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNormalizeThumbprint(t *testing.T) {
	const want = "CB11B0830BEC0892C56FDD643A3585DB1886A03F"
	good := []string{
		want,
		strings.ToLower(want),
		"cb 11 b0 83 0b ec 08 92 c5 6f dd 64 3a 35 85 db 18 86 a0 3f",
		"CB:11:B0:83:0B:EC:08:92:C5:6F:DD:64:3A:35:85:DB:18:86:A0:3F",
		string(rune(0x200E)) + want,
		"  " + want + "\r\n",
	}
	for _, in := range good {
		got, err := normalizeThumbprint(in)
		if err != nil {
			t.Errorf("normalizeThumbprint(%q): unexpected error %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("normalizeThumbprint(%q) = %q, want %q", in, got, want)
		}
	}

	bad := []string{
		"",
		"   ",
		"CB11",
		want[:39],
		want + "0",
		"ZZ11B0830BEC0892C56FDD643A3585DB1886A03F",
		want[:38] + "';",
		"'; Remove-Item x; '",
	}
	for _, in := range bad {
		got, err := normalizeThumbprint(in)
		if !errors.Is(err, ErrInvalidThumbprint) {
			t.Errorf("normalizeThumbprint(%q) = %q, %v; want ErrInvalidThumbprint", in, got, err)
		}
	}
}

func TestParseBrowseOutput(t *testing.T) {
	const thumb = "CB11B0830BEC0892C56FDD643A3585DB1886A03F"

	for _, in := range []string{"", "\r\n", "EMPTY", "EMPTY\r\n"} {
		res, err := parseBrowseOutput(in)
		if res != nil || err != nil {
			t.Errorf("parseBrowseOutput(%q) = %v, %v; want nil, nil", in, res, err)
		}
	}

	res, err := parseBrowseOutput(thumb + "|CN=box.example.com, O=Example\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if res.Thumbprint != thumb || res.Subject != "CN=box.example.com, O=Example" {
		t.Errorf("unexpected result %+v", res)
	}

	// A subject may contain the separator: only the first one splits.
	res, err = parseBrowseOutput(thumb + "|CN=a|b")
	if err != nil {
		t.Fatal(err)
	}
	if res.Subject != "CN=a|b" {
		t.Errorf("subject = %q, want %q", res.Subject, "CN=a|b")
	}

	for _, in := range []string{"something went wrong", "nothex|CN=x", thumb} {
		if res, err := parseBrowseOutput(in); err == nil {
			t.Errorf("parseBrowseOutput(%q) = %+v, nil; want an error", in, res)
		}
	}
}

func TestExportCertFromStoreBadThumbprint(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs the Windows certificate store")
	}
	for _, in := range []string{"", "abc", "'; exit 0; '"} {
		res, err := ExportCertFromStore(in, "certkit-test")
		if !errors.Is(err, ErrInvalidThumbprint) {
			res.Cleanup()
			t.Errorf("ExportCertFromStore(%q): error %v, want ErrInvalidThumbprint", in, err)
		}
	}
}

// A well-formed thumbprint that names no certificate: the call has to fail
// with the reason and leave no temporary file behind.
func TestExportCertFromStoreUnknown(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs the Windows certificate store")
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	thumb := hex.EncodeToString(raw)
	prefix := "certkit-test-" + thumb[:12]

	res, err := ExportCertFromStore(thumb, prefix)
	if err == nil {
		res.Cleanup()
		t.Fatal("a thumbprint made up at random was exported")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("error does not say the certificate was not found: %v", err)
	}
	left, _ := filepath.Glob(filepath.Join(os.TempDir(), prefix+"-*.pfx"))
	if len(left) > 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// The plumbing around the browse scripts, exercised with stand-in scripts so
// that no dialog opens: a failure has to come back as an error carrying the
// message, and a subject with non-ASCII letters has to arrive intact.
func TestBrowseStorePlumbing(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs PowerShell on Windows")
	}
	const thumb = "CB11B0830BEC0892C56FDD643A3585DB1886A03F"

	res, err := browseStore(`[Console]::Error.WriteLine('boom'); exit 1`)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("failing script: got %+v, %v; want an error carrying the message", res, err)
	}

	res, err = browseStore(`exit 0`)
	if res != nil || err != nil {
		t.Errorf("silent script: got %+v, %v; want nil, nil", res, err)
	}

	script := `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Write-Output ('` + thumb + `|CN=Espa' + [char]0xF1 + 'a')`
	res, err = browseStore(script)
	if err != nil {
		t.Fatal(err)
	}
	want := "CN=Espa" + string(rune(0xF1)) + "a"
	if res == nil || res.Thumbprint != thumb || res.Subject != want {
		t.Errorf("got %+v, want thumbprint %s and subject %q", res, thumb, want)
	}
}
