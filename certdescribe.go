package upin

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// CertDetails is what a certificate says, ready to print. Nothing in it is
// a judgment: that is CheckCert.
type CertDetails struct {
	Subject            string    `json:"subject"` // full distinguished name
	Issuer             string    `json:"issuer"`
	CommonName         string    `json:"commonName"` // of the subject
	Names              []string  `json:"names"`      // DNS names and IP addresses
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	Serial             string    `json:"serial"` // hexadecimal
	IsCA               bool      `json:"isCA"`
	SelfSigned         bool      `json:"selfSigned"`
	KeyAlgorithm       string    `json:"keyAlgorithm"`       // "ECDSA P-256", "RSA 2048", "Ed25519"
	SignatureAlgorithm string    `json:"signatureAlgorithm"` // "ECDSA-SHA256", "SHA256-RSA"
	KeyUsage           []string  `json:"keyUsage"`           // "digital signature", "certificate signing"
	ExtKeyUsage        []string  `json:"extKeyUsage"`        // "server authentication"; an unknown one as its OID
	Thumbprint         string    `json:"thumbprint"`         // SHA-1
	Fingerprint        string    `json:"fingerprint"`        // SHA-256
}

// DescribeCert extracts what a certificate says.
func DescribeCert(cert *x509.Certificate) CertDetails {
	d := CertDetails{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		CommonName:         cert.Subject.CommonName,
		Names:              append([]string(nil), cert.DNSNames...),
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		Serial:             "00",
		IsCA:               cert.IsCA,
		SelfSigned:         isSelfSigned(cert),
		KeyAlgorithm:       keyAlgorithm(cert),
		SignatureAlgorithm: "unknown",
		Thumbprint:         sha1Hex(cert),
		Fingerprint:        sha256Hex(cert),
	}
	for _, ip := range cert.IPAddresses {
		d.Names = append(d.Names, ip.String())
	}
	if cert.SerialNumber != nil && cert.SerialNumber.Sign() != 0 {
		d.Serial = fmt.Sprintf("%X", cert.SerialNumber.Bytes())
	}
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		d.SignatureAlgorithm = cert.SignatureAlgorithm.String()
	}
	for _, u := range keyUsageNames {
		if cert.KeyUsage&u.usage != 0 {
			d.KeyUsage = append(d.KeyUsage, u.name)
		}
	}
	for _, u := range cert.ExtKeyUsage {
		name, ok := extKeyUsageNames[u]
		if !ok {
			name = fmt.Sprintf("extended key usage %d", int(u))
		}
		d.ExtKeyUsage = append(d.ExtKeyUsage, name)
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		d.ExtKeyUsage = append(d.ExtKeyUsage, oid.String())
	}
	return d
}

// In the order of the bits in the certificate.
var keyUsageNames = []struct {
	usage x509.KeyUsage
	name  string
}{
	{x509.KeyUsageDigitalSignature, "digital signature"},
	{x509.KeyUsageContentCommitment, "content commitment"},
	{x509.KeyUsageKeyEncipherment, "key encipherment"},
	{x509.KeyUsageDataEncipherment, "data encipherment"},
	{x509.KeyUsageKeyAgreement, "key agreement"},
	{x509.KeyUsageCertSign, "certificate signing"},
	{x509.KeyUsageCRLSign, "CRL signing"},
	{x509.KeyUsageEncipherOnly, "encipher only"},
	{x509.KeyUsageDecipherOnly, "decipher only"},
}

var extKeyUsageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                            "any",
	x509.ExtKeyUsageServerAuth:                     "server authentication",
	x509.ExtKeyUsageClientAuth:                     "client authentication",
	x509.ExtKeyUsageCodeSigning:                    "code signing",
	x509.ExtKeyUsageEmailProtection:                "email protection",
	x509.ExtKeyUsageIPSECEndSystem:                 "IPsec end system",
	x509.ExtKeyUsageIPSECTunnel:                    "IPsec tunnel",
	x509.ExtKeyUsageIPSECUser:                      "IPsec user",
	x509.ExtKeyUsageTimeStamping:                   "time stamping",
	x509.ExtKeyUsageOCSPSigning:                    "OCSP signing",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "Microsoft server gated crypto",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:      "Netscape server gated crypto",
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "Microsoft commercial code signing",
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "Microsoft kernel code signing",
}

// keyAlgorithm names the public key of a certificate with its size or curve.
func keyAlgorithm(cert *x509.Certificate) string {
	return publicKeyName(cert.PublicKey, cert.PublicKeyAlgorithm)
}

func publicKeyName(public any, algorithm x509.PublicKeyAlgorithm) string {
	switch key := public.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + key.Curve.Params().Name
	case *ecdh.PublicKey:
		return fmt.Sprint(key.Curve())
	}
	if algorithm == x509.UnknownPublicKeyAlgorithm {
		return "unknown"
	}
	return algorithm.String()
}

// isSelfSigned reports whether the certificate is signed with its own key.
// Some old roots carry a signature that crypto/x509 no longer verifies (MD5
// and older); for those, issuer and subject being the same is the answer.
func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
	var insecure x509.InsecureAlgorithmError
	return err == nil || errors.As(err, &insecure) || errors.Is(err, x509.ErrUnsupportedAlgorithm)
}
