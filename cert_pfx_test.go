package certkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// makeChain builds an in-memory CA and a leaf certificate signed by it.
func makeChain(t *testing.T) (leafKey *ecdsa.PrivateKey, leaf, ca *x509.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test.local"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"test.local"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return leafKey, leaf, ca
}

// TestLoadTLSFromPFX covers the two cases the old x/crypto/pkcs12.Decode could
// not handle: modern PBES2/AES encoding, and a file carrying the CA chain.
func TestLoadTLSFromPFX(t *testing.T) {
	leafKey, leaf, ca := makeChain(t)

	encoders := map[string]*pkcs12.Encoder{
		"modern2023": pkcs12.Modern2023, // AES-256-CBC + SHA-2, as current Windows/OpenSSL 3.x
		"legacyDES":  pkcs12.LegacyDES,  // 3DES-SHA1, as old exports
	}

	for name, enc := range encoders {
		t.Run(name, func(t *testing.T) {
			data, err := enc.Encode(leafKey, leaf, []*x509.Certificate{ca}, "secret")
			if err != nil {
				t.Fatalf("encoding pfx: %v", err)
			}
			path := filepath.Join(t.TempDir(), "test.pfx")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}

			cert, err := LoadTLSFromPFX(path, "secret")
			if err != nil {
				t.Fatalf("LoadTLSFromPFX: %v", err)
			}
			if len(cert.Certificate) != 2 {
				t.Fatalf("expected leaf+CA in chain, got %d certs", len(cert.Certificate))
			}
			if cert.Leaf == nil || cert.Leaf.Subject.CommonName != "test.local" {
				t.Fatalf("unexpected leaf: %+v", cert.Leaf)
			}

			if _, err := LoadTLSFromPFX(path, "wrong"); err == nil {
				t.Fatal("expected error with wrong password")
			}
		})
	}
}
