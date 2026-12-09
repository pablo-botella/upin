package certkit

import (
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A CA minted a moment ago is in no trust store: the answer has to be no.
func TestCheckCATrustedFreshCA(t *testing.T) {
	paths, err := GenerateCerts(CertGenOptions{
		CertsDir:     t.TempDir(),
		Organization: "Test",
		CAName:       "Test CA",
		Hostname:     "localhost",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCATrusted(paths.CACert); err == nil {
		t.Fatal("a freshly generated CA is reported as trusted")
	}
	if IsCATrusted(paths.CACert) {
		t.Fatal("IsCATrusted disagrees with CheckCATrusted")
	}
}

// The server certificate signed by an untrusted CA is not trusted either.
func TestCheckCATrustedLeafOfFreshCA(t *testing.T) {
	paths, err := GenerateCerts(CertGenOptions{
		CertsDir:     t.TempDir(),
		Organization: "Test",
		CAName:       "Test CA",
		Hostname:     "localhost",
	})
	if err != nil {
		t.Fatal(err)
	}
	if IsCATrusted(paths.ServerCert) {
		t.Fatal("a certificate signed by an untrusted CA is reported as trusted")
	}
}

func TestCheckCATrustedBadInput(t *testing.T) {
	dir := t.TempDir()
	if IsCATrusted(filepath.Join(dir, "missing.crt")) {
		t.Fatal("a missing file is reported as trusted")
	}
	junk := filepath.Join(dir, "junk.crt")
	if err := os.WriteFile(junk, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if IsCATrusted(junk) {
		t.Fatal("a file without a certificate is reported as trusted")
	}
}

// A root the system already trusts has to come out as trusted. The root is
// taken from the Windows store itself; nothing is installed.
func TestCheckCATrustedSystemRoot(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs the Windows certificate store")
	}
	script := `$c = Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.NotAfter -gt (Get-Date).AddDays(30) -and $_.NotBefore -lt (Get-Date) -and $_.Subject -eq $_.Issuer } | Select-Object -First 1
if ($c) { [Convert]::ToBase64String($c.RawData) }`
	out, err := exec.Command("powershell", "-NoProfile", "-Command", script).Output()
	if err != nil {
		t.Skipf("cannot read the Windows root store: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil || len(der) == 0 {
		t.Skip("no usable root found in the Windows store")
	}
	path := filepath.Join(t.TempDir(), "root.crt")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckCATrusted(path); err != nil {
		t.Fatalf("a root from the system store is reported as untrusted: %v", err)
	}
}
