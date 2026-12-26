package upin

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func readFileT(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func parseCertFile(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(readFileT(t, path))
	if block == nil {
		t.Fatalf("no PEM block in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestGenerateCertsReuse: the CA must survive re-runs untouched; the server
// leaf is reused when it still matches and regenerated (with the SAME CA)
// when the hostname changes.
func TestGenerateCertsReuse(t *testing.T) {
	ca := caT(t)
	opts := CertGenOptions{
		CertsDir:     t.TempDir(),
		Organization: "T",
		Hostnames:    []string{"one.local"},
		CACertPath:   ca.Cert,
		CAKeyPath:    ca.Key,
	}

	p1, err := GenerateCerts(opts)
	if err != nil {
		t.Fatal(err)
	}
	ca1 := readFileT(t, p1.CACert)
	leaf1 := readFileT(t, p1.ServerCert)

	// Same hostname → everything reused byte-for-byte.
	if _, err := GenerateCerts(opts); err != nil {
		t.Fatal(err)
	}
	if string(readFileT(t, p1.CACert)) != string(ca1) {
		t.Fatal("CA changed on identical re-run")
	}
	if string(readFileT(t, p1.ServerCert)) != string(leaf1) {
		t.Fatal("server cert changed on identical re-run")
	}

	// Different hostname → SAME CA, new leaf covering the new name.
	opts.Hostnames = []string{"two.local"}
	p2, err := GenerateCerts(opts)
	if err != nil {
		t.Fatal(err)
	}
	if string(readFileT(t, p2.CACert)) != string(ca1) {
		t.Fatal("CA regenerated on hostname change — must stay stable")
	}
	if string(readFileT(t, p2.ServerCert)) == string(leaf1) {
		t.Fatal("server cert not regenerated on hostname change")
	}
	leaf := parseCertFile(t, p2.ServerCert)
	if err := leaf.VerifyHostname("two.local"); err != nil {
		t.Fatalf("new leaf does not cover two.local: %v", err)
	}
	if err := leaf.CheckSignatureFrom(parseCertFile(t, p2.CACert)); err != nil {
		t.Fatalf("new leaf not signed by the reused CA: %v", err)
	}
}

// TestGenerateCertsExternalCA: signing with operator-provided CA files —
// including an RSA (PKCS#1) CA produced elsewhere — and leaf reuse across runs.
func TestGenerateCertsExternalCA(t *testing.T) {
	// Build an RSA CA "elsewhere".
	caDir := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "External RSA CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertPath := filepath.Join(caDir, "external-ca.crt")
	caKeyPath := filepath.Join(caDir, "external-ca.key")
	if err := os.WriteFile(caCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caKeyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}), 0600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	opts := CertGenOptions{
		CertsDir:     dir,
		Organization: "T",
		Hostnames:    []string{"srv.local"},
		CACertPath:   caCertPath,
		CAKeyPath:    caKeyPath,
	}
	p, err := GenerateCerts(opts)
	if err != nil {
		t.Fatal(err)
	}
	leaf := parseCertFile(t, p.ServerCert)
	if err := leaf.CheckSignatureFrom(parseCertFile(t, caCertPath)); err != nil {
		t.Fatalf("leaf not signed by external CA: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); !os.IsNotExist(err) {
		t.Fatal("external CA key must never be copied into CertsDir")
	}

	// Re-run → leaf reused.
	leafBytes := readFileT(t, p.ServerCert)
	if _, err := GenerateCerts(opts); err != nil {
		t.Fatal(err)
	}
	if string(readFileT(t, p.ServerCert)) != string(leafBytes) {
		t.Fatal("matching leaf regenerated on re-run with external CA")
	}

	// A leaf signed by a DIFFERENT CA in place → must be re-signed.
	other := caT(t)
	pOther, err := GenerateCerts(CertGenOptions{
		CertsDir: t.TempDir(), Organization: "T", Hostnames: []string{"srv.local"}, CACertPath: other.Cert, CAKeyPath: other.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	copyFile(t, pOther.ServerCert, p.ServerCert)
	copyFile(t, pOther.ServerKey, p.ServerKey)
	if _, err := GenerateCerts(opts); err != nil {
		t.Fatal(err)
	}
	leaf = parseCertFile(t, p.ServerCert)
	if err := leaf.CheckSignatureFrom(parseCertFile(t, caCertPath)); err != nil {
		t.Fatalf("foreign-signed leaf not replaced: %v", err)
	}
}

// TestGenerateCertsInMemoryCA: CA handed over in memory (the certificate-store
// case) — public cert written for distribution, key never on disk.
func TestGenerateCertsInMemoryCA(t *testing.T) {
	caKey, caLeaf, _ := makeCAOnly(t)

	dir := t.TempDir()
	p, err := GenerateCerts(CertGenOptions{
		CertsDir:     dir,
		Organization: "T",
		Hostnames:    []string{"mem.local"},
		CACert:       caLeaf,
		CAKey:        caKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf := parseCertFile(t, p.ServerCert)
	if err := leaf.CheckSignatureFrom(caLeaf); err != nil {
		t.Fatalf("leaf not signed by in-memory CA: %v", err)
	}
	if parseCertFile(t, filepath.Join(dir, "ca.crt")).Subject.CommonName != caLeaf.Subject.CommonName {
		t.Fatal("public CA cert not written into CertsDir")
	}
	if p.CAKey != "" {
		t.Fatal("CAKey path must be empty for an in-memory CA")
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); !os.IsNotExist(err) {
		t.Fatal("in-memory CA key must never land on disk")
	}
}

// TestGenerateCertsEmptyFields: a call that would write a certificate naming
// nothing is refused and leaves nothing behind; an empty organization is left
// out of the subject instead of being written with no value.
func TestGenerateCertsEmptyFields(t *testing.T) {
	// No hostname and nothing in place: no server certificate.
	ca := caT(t)
	dir := t.TempDir()
	if _, err := GenerateCerts(CertGenOptions{CertsDir: dir, Organization: "T", CACertPath: ca.Cert, CAKeyPath: ca.Key}); err == nil {
		t.Fatal("a server certificate was issued without a hostname")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) > 0 {
		t.Fatalf("files written by a refused call: %v", left)
	}

	// No organization: the attribute is absent from the subject.
	dir = t.TempDir()
	opts := CertGenOptions{CertsDir: dir, CACertPath: ca.Cert, CAKeyPath: ca.Key, Hostnames: []string{"box.example.com"}}
	p, err := GenerateCerts(opts)
	if err != nil {
		t.Fatal(err)
	}
	if org := parseCertFile(t, p.ServerCert).Subject.Organization; len(org) > 0 {
		t.Errorf("organization %q, want none", org)
	}

	// No hostname with a good server certificate in place: it is kept, as
	// before, since nothing has to be issued.
	opts.Hostnames = nil
	p, err = GenerateCerts(opts)
	if err != nil {
		t.Fatalf("reuse without a hostname: %v", err)
	}
	if p.ServerCreated {
		t.Fatal("server certificate reissued without a hostname")
	}

	// The same call fails once a certificate has to be issued.
	opts.ForceServer = true
	opts.Overwrite = true
	if _, err := GenerateCerts(opts); err == nil {
		t.Fatal("a server certificate was reissued without a hostname")
	}
}

func makeCAOnly(t *testing.T) (*rsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "Mem CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert, der
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.WriteFile(dst, readFileT(t, src), 0600); err != nil {
		t.Fatal(err)
	}
}
