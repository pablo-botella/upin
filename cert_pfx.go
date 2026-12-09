package certkit

import (
	"crypto/tls"
	"fmt"
	"os"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// LoadTLSFromPFX reads a PKCS#12 (.pfx / .p12) file and returns a tls.Certificate
// with the private key, the leaf certificate and any intermediate CA certificates
// found in the file, in leaf-first order as required by crypto/tls.
//
// go-pkcs12 DecodeChain understands both legacy encodings (RC2/3DES-SHA1) and
// the modern ones (PBES2/AES, as produced by current Windows exports and
// OpenSSL 3.x), and accepts files carrying the full certificate chain — the two
// cases where the old x/crypto/pkcs12.Decode failed with a misleading
// "wrong password" style error.
func LoadTLSFromPFX(path, password string) (tls.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("reading pfx %s: %w", path, err)
	}

	key, leaf, caCerts, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("decoding pfx: %w", err)
	}

	cert := tls.Certificate{
		Certificate: [][]byte{leaf.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}
	for _, ca := range caCerts {
		cert.Certificate = append(cert.Certificate, ca.Raw)
	}
	return cert, nil
}
