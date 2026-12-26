package upin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// issuedT is a certificate made in a test, with its key.
type issuedT struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// issueT makes a certificate valid for a year, signed by parent or by itself
// when parent is nil. edit may change the template before it is signed.
func issueT(t *testing.T, cn string, parent *issuedT, edit func(*x509.Certificate)) *issuedT {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return issueKeyT(t, cn, key, parent, edit)
}

func issueKeyT(t *testing.T, cn string, key crypto.Signer, parent *issuedT, edit func(*x509.Certificate)) *issuedT {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: newCertSerial(),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * day),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if edit != nil {
		edit(tpl)
	}
	signerCert, signerKey := tpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issuedT{cert, key}
}

func asCA(c *x509.Certificate) {
	c.NotBefore = time.Now().Add(-100 * day) // older than anything it signs
	c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func keyPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func writeT(t *testing.T, dir, name string, parts ...[]byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, slices.Concat(parts...), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// unreadableDER has the shape of a certificate and is refused by crypto/x509.
func unreadableDER(t *testing.T) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Content   struct{ A int }
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}},
		Signature: asn1.BitString{Bytes: []byte{1}, BitLength: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// pfxShapedDER has the outer shape of a PKCS#12 file and nothing inside.
func pfxShapedDER(t *testing.T) []byte {
	t.Helper()
	type authSafe struct{ ContentType asn1.ObjectIdentifier }
	der, err := asn1.Marshal(struct {
		Version  int
		AuthSafe authSafe
	}{3, authSafe{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Each warning on its own, and the cases that give none.
func TestCheckCert(t *testing.T) {
	root := issueT(t, "Root", nil, asCA)
	inter := issueT(t, "Intermediate", root, asCA)
	other := issueT(t, "Other", nil, asCA)
	named := func(c *x509.Certificate) {
		c.DNSNames = []string{"box.example.com"}
		c.IPAddresses = []net.IP{net.ParseIP("10.0.0.5")}
	}
	leaf := issueT(t, "box.example.com", inter, named)
	expired := issueT(t, "old", inter, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().Add(-20*day), time.Now().Add(-10*day)
	})
	future := issueT(t, "new", inter, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(10 * day) })
	closing := issueT(t, "closing", inter, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(10 * day) })
	caFile := writeT(t, t.TempDir(), "inter.crt", certPEM(inter.cert))

	certs := func(list ...*issuedT) []*x509.Certificate {
		out := []*x509.Certificate{}
		for _, c := range list {
			out = append(out, c.cert)
		}
		return out
	}
	tests := []struct {
		name  string
		cert  *issuedT
		check CertCheck
		want  []string // the start of each warning, in order
	}{
		{"nothing asked", leaf, CertCheck{}, nil},
		{"expired", expired, CertCheck{}, []string{"expired on "}},
		{"not yet valid", future, CertCheck{}, []string{"not valid until "}},
		{"closing, default margin", closing, CertCheck{}, []string{"expires on "}},
		{"closing, short margin", closing, CertCheck{Margin: 5 * day}, nil},
		{"good, long margin", leaf, CertCheck{Margin: 400 * day}, []string{"expires on "}},
		{"name", leaf, CertCheck{Hostname: "box.example.com"}, nil},
		{"address", leaf, CertCheck{Hostname: "10.0.0.5"}, nil},
		{"other name", leaf, CertCheck{Hostname: "www.example.com"}, []string{"does not cover "}},
		{"other address", leaf, CertCheck{Hostname: "10.0.0.6"}, []string{"does not cover "}},
		{"CA", leaf, CertCheck{CA: inter.cert}, nil},
		{"other CA", leaf, CertCheck{CA: other.cert}, []string{"not signed by the CA CN=Other,"}},
		{"CA file", leaf, CertCheck{CAPath: caFile}, nil},
		{"CA wins over its file", leaf, CertCheck{CA: other.cert, CAPath: caFile}, []string{"not signed by "}},
		{"full chain", leaf, CertCheck{Roots: certs(root), Intermediates: certs(inter)}, nil},
		{"no intermediate", leaf, CertCheck{Roots: certs(root)}, []string{"its chain does not end "}},
		{"other root", leaf, CertCheck{Roots: certs(other), Intermediates: certs(inter)}, []string{"its chain "}},
		{"no roots at all", leaf, CertCheck{Roots: certs(), Intermediates: certs(inter)}, []string{"its chain "}},
		{"system", leaf, CertCheck{SystemTrust: true, Intermediates: certs(inter, root)}, []string{"not trusted by "}},
		{"roots or system", leaf,
			CertCheck{SystemTrust: true, Roots: certs(root), Intermediates: certs(inter)}, nil},
		{"neither roots nor system", leaf,
			CertCheck{SystemTrust: true, Roots: certs(other), Intermediates: certs(inter)}, []string{"its chain "}},
		{"expired, good chain", expired,
			CertCheck{Roots: certs(root), Intermediates: certs(inter)}, []string{"expired on "}},
		{"future, good chain", future,
			CertCheck{Roots: certs(root), Intermediates: certs(inter)}, []string{"not valid until "}},
		{"expired, bad chain", expired, CertCheck{Roots: certs(other)}, []string{"expired on ", "its chain "}},
		{"key", leaf, CertCheck{Key: leaf.key}, nil},
		{"other key", leaf, CertCheck{Key: other.key}, []string{"the private key "}},
		{"all at once", closing,
			CertCheck{Hostname: "x.example.com", CA: other.cert, Roots: certs(other), Key: other.key},
			[]string{"expires on ", "does not cover ", "not signed by ", "its chain ", "the private key "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CheckCert(tt.cert.cert, tt.check)
			if err != nil {
				t.Fatal(err)
			}
			ok := slices.EqualFunc(got, tt.want, func(g, w string) bool { return strings.HasPrefix(g, w) })
			if !ok {
				t.Fatalf("got %q, want warnings starting with %q", got, tt.want)
			}
		})
	}
}

// A CA file that cannot be read is an error; IgnoreBadCA completes the other
// checks and returns the error with their warnings.
func TestCheckCertBadCA(t *testing.T) {
	dir := t.TempDir()
	good := issueT(t, "CA", nil, asCA)
	leaf := issueT(t, "box.example.com", good, nil)
	files := map[string]string{
		"missing": filepath.Join(dir, "missing.crt"),
		"junk":    writeT(t, dir, "junk.crt", []byte("not a certificate")),
		"corrupt first": writeT(t, dir, "corrupt.crt",
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), certPEM(good.cert)),
	}
	for name, path := range files {
		t.Run(name, func(t *testing.T) {
			check := CertCheck{CAPath: path, Hostname: "other.example.com"}
			got, err := CheckCert(leaf.cert, check)
			if !errors.Is(err, ErrBadCA) || got != nil {
				t.Fatalf("got %q, %v; want no warnings and ErrBadCA", got, err)
			}
			check.IgnoreBadCA = true
			got, err = CheckCert(leaf.cert, check)
			if !errors.Is(err, ErrBadCA) || len(got) != 1 || !strings.HasPrefix(got[0], "does not cover ") {
				t.Fatalf("got %q, %v; want the hostname warning and ErrBadCA", got, err)
			}
		})
	}
	if _, err := CheckCert(leaf.cert, CertCheck{CAPath: files["missing"]}); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the reason is lost: %v", err)
	}
}

func TestCheckCertCannotCheck(t *testing.T) {
	leaf := issueT(t, "x", nil, nil)
	if _, err := CheckCert(leaf.cert, CertCheck{Key: "not a key"}); err == nil {
		t.Fatal("a key of an unknown type was accepted")
	}
	if _, err := CheckCert(nil, CertCheck{}); err == nil {
		t.Fatal("a nil certificate was accepted")
	}
}

func TestDescribeCert(t *testing.T) {
	ca := issueT(t, "Example CA", nil, asCA)
	leaf := issueT(t, "box.example.com", ca, func(c *x509.Certificate) {
		c.Subject.Organization = []string{"Example"}
		c.SerialNumber.SetInt64(0xABC)
		c.DNSNames = []string{"box.example.com", "www.example.com"}
		c.IPAddresses = []net.IP{net.ParseIP("10.0.0.5")}
		c.KeyUsage |= x509.KeyUsageKeyEncipherment
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
	})
	d := DescribeCert(leaf.cert)
	for _, f := range []struct{ name, got, want string }{
		{"Subject", d.Subject, "CN=box.example.com,O=Example"},
		{"Issuer", d.Issuer, "CN=Example CA"},
		{"CommonName", d.CommonName, "box.example.com"},
		{"Names", strings.Join(d.Names, " "), "box.example.com www.example.com 10.0.0.5"},
		{"Serial", d.Serial, "0ABC"},
		{"KeyAlgorithm", d.KeyAlgorithm, "ECDSA P-256"},
		{"SignatureAlgorithm", d.SignatureAlgorithm, "ECDSA-SHA256"},
		{"KeyUsage", strings.Join(d.KeyUsage, ", "), "digital signature, key encipherment"},
		{"ExtKeyUsage", strings.Join(d.ExtKeyUsage, ", "), "server authentication, 1.2.3.4"},
	} {
		if f.got != f.want {
			t.Errorf("%s = %q, want %q", f.name, f.got, f.want)
		}
	}
	if d.IsCA || d.SelfSigned {
		t.Errorf("IsCA = %v, SelfSigned = %v for a server certificate", d.IsCA, d.SelfSigned)
	}
	if !d.NotBefore.Equal(leaf.cert.NotBefore) || !d.NotAfter.Equal(leaf.cert.NotAfter) {
		t.Error("the dates are not those of the certificate")
	}
	entry := CertEntry{Cert: leaf.cert}
	if len(d.Thumbprint) != 40 || d.Thumbprint != entry.Thumbprint() {
		t.Errorf("Thumbprint = %q", d.Thumbprint)
	}
	if len(d.Fingerprint) != 64 || d.Fingerprint != entry.Fingerprint() {
		t.Errorf("Fingerprint = %q", d.Fingerprint)
	}

	if d := DescribeCert(ca.cert); !d.IsCA || !d.SelfSigned {
		t.Errorf("IsCA = %v, SelfSigned = %v for a root", d.IsCA, d.SelfSigned)
	}
	// Issued by a CA of the same name: the subject repeats, the key does not.
	if d := DescribeCert(issueT(t, "Example CA", ca, nil).cert); d.SelfSigned {
		t.Error("a certificate signed by another key is reported as self-signed")
	}
}

func TestDescribeCertKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for want, key := range map[string]crypto.Signer{"RSA 2048": rsaKey, "Ed25519": edKey} {
		c := issueKeyT(t, "x", key, nil, nil)
		if got := DescribeCert(c.cert).KeyAlgorithm; got != want {
			t.Errorf("KeyAlgorithm = %q, want %q", got, want)
		}
		if got, err := CheckCert(c.cert, CertCheck{Key: key}); err != nil || len(got) != 0 {
			t.Errorf("%s: its own key gives %q, %v", want, got, err)
		}
	}
}
