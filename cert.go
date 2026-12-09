package certkit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrCertExists is returned by GenerateCerts when ForceServer is set, the
// target server certificate or key file already exists and Overwrite is not.
var ErrCertExists = errors.New("certificate file already exists")

// CertGenOptions configures CA + server certificate generation.
type CertGenOptions struct {
	CertsDir     string // output directory for cert files
	Organization string // X.509 Organization field
	CAName       string // CA CommonName
	Hostname     string // server CommonName + SAN
	CAYears      int    // CA validity in years (default 10)
	ServerYears  int    // server cert validity in years (default 2)

	// CACertPath / CAKeyPath: when both are set, the server cert is signed with
	// this existing CA (any filename) instead of creating or reusing one in
	// CertsDir. The CA files are NOT written into CertsDir — they stay wherever the
	// operator keeps them. This is how a single shared CA is reused across installs
	// and portable packages.
	CACertPath string
	CAKeyPath  string

	// CACert / CAKey: in-memory CA material (e.g. exported from the Windows
	// certificate store). Takes precedence over CACertPath/CAKeyPath. Only the
	// public ca.crt is written into CertsDir (for client trust distribution);
	// the private key never touches the disk.
	CACert *x509.Certificate
	CAKey  crypto.Signer

	// ServerCertName is the base name of the server certificate files inside
	// CertsDir: "server" gives server.crt + server.key, which is the default.
	ServerCertName string

	// ForceServer always issues a new server certificate, even when the one
	// in place is still valid for the CA and hostname. The CA is never
	// affected. Unless Overwrite is also set, existing target files make the
	// call fail with ErrCertExists instead of being replaced.
	ForceServer bool
	Overwrite   bool
}

// CertPaths holds the paths to generated certificate files and says which
// of them this call actually wrote.
type CertPaths struct {
	CACert     string
	CAKey      string
	ServerCert string
	ServerKey  string

	CACreated     bool // a new CA was minted in CertsDir
	ServerCreated bool // a new server certificate was issued (else reused)
}

// GenerateCerts creates a self-signed CA and a server certificate signed by it.
// The hostname is added as a SAN (Subject Alternative Name).
func GenerateCerts(opts CertGenOptions) (*CertPaths, error) {
	if err := os.MkdirAll(opts.CertsDir, 0700); err != nil {
		return nil, fmt.Errorf("creating certs dir: %w", err)
	}

	caYears := opts.CAYears
	if caYears <= 0 {
		caYears = 10
	}
	serverYears := opts.ServerYears
	if serverYears <= 0 {
		serverYears = 2
	}

	name := opts.ServerCertName
	if name == "" {
		name = "server"
	}
	paths := &CertPaths{
		CACert:     filepath.Join(opts.CertsDir, "ca.crt"),
		CAKey:      filepath.Join(opts.CertsDir, "ca.key"),
		ServerCert: filepath.Join(opts.CertsDir, name+".crt"),
		ServerKey:  filepath.Join(opts.CertsDir, name+".key"),
	}

	// Explicit regeneration never silently replaces files the operator may
	// still need: an existing target is an error unless Overwrite says so.
	if opts.ForceServer && !opts.Overwrite {
		for _, p := range []string{paths.ServerCert, paths.ServerKey} {
			if fileExists(p) {
				return nil, fmt.Errorf("%w: %s", ErrCertExists, p)
			}
		}
	}

	// keepServer reports whether the server leaf in place can stay: never
	// when regeneration was asked for explicitly.
	keepServer := func(caCert *x509.Certificate) bool {
		return !opts.ForceServer &&
			fileExists(paths.ServerCert) && fileExists(paths.ServerKey) &&
			serverCertUpToDate(paths.ServerCert, caCert, opts.Hostname)
	}

	var caCert *x509.Certificate
	var caKey crypto.Signer

	// Resolve the CA (never regenerated once it exists — a CA already trusted
	// by clients must stay stable; only the server leaf is refreshed, and only
	// when it no longer matches: different CA, different hostname, or expiring).
	switch {
	case opts.CACert != nil && opts.CAKey != nil:
		// In-memory CA (e.g. exported from the Windows certificate store). Only
		// the PUBLIC cert is written into CertsDir, for client trust
		// distribution; the private key never touches the disk here.
		caCert = opts.CACert
		caKey = opts.CAKey
		if err := writePEM(paths.CACert, "CERTIFICATE", caCert.Raw); err != nil {
			return nil, err
		}
		paths.CAKey = ""
		if keepServer(caCert) {
			return paths, nil
		}

	case opts.CACertPath != "" && opts.CAKeyPath != "":
		// Operator-provided CA files (any filename). They stay where they are —
		// never copied into CertsDir; only the server cert lands here.
		paths.CACert = opts.CACertPath
		paths.CAKey = opts.CAKeyPath
		var err error
		caCert, caKey, err = loadCA(opts.CACertPath, opts.CAKeyPath)
		if err != nil {
			return nil, fmt.Errorf("loading provided CA: %w", err)
		}
		if keepServer(caCert) {
			return paths, nil
		}

	case fileExists(paths.CACert) && fileExists(paths.CAKey):
		// Reuse the CA already living in CertsDir.
		var err error
		caCert, caKey, err = loadCA(paths.CACert, paths.CAKey)
		if err != nil {
			return nil, fmt.Errorf("loading existing CA: %w", err)
		}
		if keepServer(caCert) {
			return paths, nil
		}

	default:
		// No CA anywhere: create one.
		newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating CA key: %w", err)
		}

		caTemplate := &x509.Certificate{
			SerialNumber: newCertSerial(),
			Subject: pkix.Name{
				Organization: []string{opts.Organization},
				CommonName:   opts.CAName,
			},
			NotBefore:             time.Now(),
			NotAfter:              time.Now().Add(time.Duration(caYears) * 365 * 24 * time.Hour),
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
		}

		caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &newKey.PublicKey, newKey)
		if err != nil {
			return nil, fmt.Errorf("creating CA cert: %w", err)
		}

		caCert, err = x509.ParseCertificate(caCertDER)
		if err != nil {
			return nil, fmt.Errorf("parsing CA cert: %w", err)
		}
		caKey = newKey

		if err := writePEM(paths.CACert, "CERTIFICATE", caCertDER); err != nil {
			return nil, err
		}
		if err := writeKeyPEM(paths.CAKey, newKey); err != nil {
			return nil, err
		}
		paths.CACreated = true
	}

	// (Re)generate the server cert, signed by the reused or newly created CA.
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating server key: %w", err)
	}

	serverTemplate := &x509.Certificate{
		SerialNumber: newCertSerial(),
		Subject: pkix.Name{
			Organization: []string{opts.Organization},
			CommonName:   opts.Hostname,
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Duration(serverYears) * 365 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
	}

	if ip := net.ParseIP(opts.Hostname); ip != nil {
		serverTemplate.IPAddresses = []net.IP{ip}
	} else {
		serverTemplate.DNSNames = []string{opts.Hostname}
	}
	serverTemplate.IPAddresses = append(serverTemplate.IPAddresses, net.ParseIP("127.0.0.1"))

	serverCertDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("creating server cert: %w", err)
	}

	if err := writePEM(paths.ServerCert, "CERTIFICATE", serverCertDER); err != nil {
		return nil, err
	}
	if err := writeKeyPEM(paths.ServerKey, serverKey); err != nil {
		return nil, err
	}
	paths.ServerCreated = true

	return paths, nil
}

// serverCertUpToDate reports whether the server certificate at certPath can
// keep serving: signed by the given CA, not close to expiry (30-day margin),
// and covering the requested hostname/IP. When it cannot, the caller
// regenerates the leaf — the CA itself always stays untouched.
func serverCertUpToDate(certPath string, caCert *x509.Certificate, hostname string) bool {
	cert, err := readCertPEM(certPath)
	if err != nil {
		return false
	}
	if cert.CheckSignatureFrom(caCert) != nil {
		return false
	}
	if time.Now().Add(30 * 24 * time.Hour).After(cert.NotAfter) {
		return false
	}
	return hostname == "" || certCoversHost(cert, hostname)
}

// ServerCertInfo describes an existing server certificate for a configuration
// screen: who it was issued to, until when, and what does not add up.
type ServerCertInfo struct {
	Subject  string // CommonName
	NotAfter time.Time
	Warnings []string
}

// InspectServerCert reads the server certificate at certPath and reports
// whether it covers hostname, whether it has expired or is about to (30-day
// margin) and, when caCertPath names a readable CA, whether that CA signed
// it. Nothing is written: this is the check behind "use existing
// certificate", where problems are reported, never fixed by regenerating.
func InspectServerCert(certPath, hostname, caCertPath string) (*ServerCertInfo, error) {
	cert, err := readCertPEM(certPath)
	if err != nil {
		return nil, err
	}
	info := &ServerCertInfo{Subject: cert.Subject.CommonName, NotAfter: cert.NotAfter}
	now := time.Now()
	switch {
	case now.After(cert.NotAfter):
		info.Warnings = append(info.Warnings, "expired on "+cert.NotAfter.Format("2006-01-02"))
	case now.Add(30 * 24 * time.Hour).After(cert.NotAfter):
		info.Warnings = append(info.Warnings, "expires on "+cert.NotAfter.Format("2006-01-02")+", less than 30 days from now")
	}
	if hostname != "" && !certCoversHost(cert, hostname) {
		info.Warnings = append(info.Warnings,
			fmt.Sprintf("does not cover the configured hostname %s (it is issued for %s)", hostname, certNames(cert)))
	}
	if caCertPath != "" {
		if ca, err := readCertPEM(caCertPath); err == nil && cert.CheckSignatureFrom(ca) != nil {
			info.Warnings = append(info.Warnings, "not signed by the CA "+caCertPath+", so devices trusting that CA will reject it")
		}
	}
	return info, nil
}

// readCertPEM reads the first certificate of a PEM file.
func readCertPEM(path string) (*x509.Certificate, error) {
	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cert, nil
}

// certCoversHost reports whether the certificate is valid for the hostname
// or IP address.
func certCoversHost(cert *x509.Certificate, hostname string) bool {
	if ip := net.ParseIP(hostname); ip != nil {
		for _, cip := range cert.IPAddresses {
			if cip.Equal(ip) {
				return true
			}
		}
		return false
	}
	return cert.VerifyHostname(hostname) == nil
}

// certNames lists the names a certificate is issued for, for messages.
func certNames(cert *x509.Certificate) string {
	var names []string
	names = append(names, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 && cert.Subject.CommonName != "" {
		names = append(names, cert.Subject.CommonName)
	}
	if len(names) == 0 {
		return "no name"
	}
	return strings.Join(names, ", ")
}

func newCertSerial() *big.Int {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	return serial
}

func writePEM(path string, blockType string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: blockType, Bytes: data})
}

func writeKeyPEM(path string, key *ecdsa.PrivateKey) error {
	data, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshaling key: %w", err)
	}
	return writePEM(path, "EC PRIVATE KEY", data)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// loadCA loads an existing CA certificate and its private key from PEM files,
// so a CA already trusted by the OS is reused instead of minting a new one.
func loadCA(certPath, keyPath string) (*x509.Certificate, crypto.Signer, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading CA cert: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("decoding CA cert PEM in %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA cert: %w", err)
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading CA key: %w", err)
	}
	kblock, _ := pem.Decode(keyPEM)
	if kblock == nil {
		return nil, nil, fmt.Errorf("decoding CA key PEM in %s", keyPath)
	}
	key, err := parsePrivateKey(kblock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA key: %w", err)
	}
	return cert, key, nil
}

// parsePrivateKey understands EC, PKCS#1 (RSA) and PKCS#8 private keys, so a
// CA produced elsewhere (OpenSSL, Windows) can sign too.
func parsePrivateKey(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
		return nil, fmt.Errorf("unsupported private key type %T", k)
	}
	return nil, fmt.Errorf("unrecognized private key format (EC, PKCS#1 and PKCS#8 supported)")
}
