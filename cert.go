package upin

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

// ErrCertExists is returned when a file that would have to be replaced is
// already there: a CA file, which is never replaced, or a server certificate
// or key file when GenerateCerts has ForceServer and not Overwrite. Test it
// with errors.Is.
var ErrCertExists = errors.New("certificate file already exists")

// ErrNoCA is returned by GenerateCerts when the caller names no CA to sign
// with: neither CACertPath with CAKeyPath nor CACert with CAKey. Test it with
// errors.Is.
var ErrNoCA = errors.New("no CA to sign with: give its certificate and its key")

// errNoHostname is returned when a server certificate has to be issued and
// Hostnames is empty: the certificate would name nothing.
var errNoHostname = errors.New("Hostnames needs at least one name to issue a server certificate")

// CertGenOptions configures GenerateCerts.
type CertGenOptions struct {
	CertsDir     string // output directory for cert files
	Organization string // X.509 Organization field
	ServerYears  int    // server cert validity in years (default 2)

	// Hostnames are the DNS names and IP addresses the server certificate is
	// issued for, and no other is added. The first one is also its CommonName.
	Hostnames []string

	// CACertPath / CAKeyPath: PEM files of the CA that signs (any filename).
	// They are NOT written into CertsDir: they stay wherever the operator
	// keeps them. This is how a single shared CA is used across installs and
	// portable packages.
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
	// in place is still valid for the CA and hostnames. The CA is never
	// affected. Unless Overwrite is also set, existing target files make the
	// call fail with ErrCertExists instead of being replaced.
	ForceServer bool
	Overwrite   bool

	// KeyEncipherment also gives the server certificate that key usage,
	// which some servers with an RSA key need for old clients. A certificate
	// in place without it is then not reused.
	KeyEncipherment bool
}

// CertPaths holds the paths to generated certificate files and says which
// of them this call actually wrote.
type CertPaths struct {
	CACert     string
	CAKey      string
	ServerCert string
	ServerKey  string

	ServerCreated bool // a new server certificate was issued (else reused)
}

// GenerateCerts issues a server certificate signed by the CA it is given:
// CACertPath with CAKeyPath, or CACert with CAKey. It never creates a CA and
// never picks one up from CertsDir: without a CA it fails with ErrNoCA, and
// CreateCA is the one that creates. The hostnames become the SANs (Subject
// Alternative Names) of the certificate. A server certificate in place that
// is still good for that CA and those hostnames is kept.
func GenerateCerts(opts CertGenOptions) (*CertPaths, error) {
	if (opts.CACert == nil || opts.CAKey == nil) && (opts.CACertPath == "" || opts.CAKeyPath == "") {
		return nil, ErrNoCA
	}
	dnsNames, ipAddresses, err := splitHostnames(opts.Hostnames)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.CertsDir, 0700); err != nil {
		return nil, fmt.Errorf("creating certs dir: %w", err)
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
			serverCertUpToDate(paths.ServerCert, caCert, opts.Hostnames, opts.KeyEncipherment)
	}

	var caCert *x509.Certificate
	var caKey crypto.Signer

	// The CA is the one the caller names, and no other. Only the server leaf
	// is refreshed, and only when it no longer matches: different CA, a
	// hostname not covered, or expiring.
	switch {
	case opts.CACert != nil && opts.CAKey != nil:
		// In-memory CA (e.g. exported from the Windows certificate store). Only
		// the PUBLIC cert is written into CertsDir, for client trust
		// distribution; the private key never touches the disk here.
		caCert = opts.CACert
		caKey = opts.CAKey
		// A ca.crt with its ca.key is another CA that lives here, and a CA
		// is never replaced.
		if fileExists(paths.CACert) && fileExists(paths.CAKey) {
			if old, err := readCertPEM(paths.CACert); err != nil || !old.Equal(caCert) {
				return nil, fmt.Errorf("%w: another CA lives in %s", ErrCertExists, opts.CertsDir)
			}
		}
		if err := writePEM(paths.CACert, "CERTIFICATE", caCert.Raw); err != nil {
			return nil, err
		}
		paths.CAKey = ""
		if keepServer(caCert) {
			return paths, nil
		}

	default:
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

	}

	// (Re)generate the server cert, signed by that CA.
	if len(opts.Hostnames) == 0 {
		return nil, errNoHostname
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating server key: %w", err)
	}

	serverCertDER, err := issueServerCert(serverLeaf{
		subject:         certSubject(opts.Organization, opts.Hostnames[0]),
		dnsNames:        dnsNames,
		ips:             ipAddresses,
		years:           opts.ServerYears,
		keyEncipherment: opts.KeyEncipherment,
	}, &serverKey.PublicKey, caCert, caKey)
	if err != nil {
		return nil, err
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

// serverLeaf is what varies from one server certificate to another.
type serverLeaf struct {
	subject         pkix.Name
	dnsNames        []string
	ips             []net.IP
	years           int // default 2
	keyEncipherment bool
}

// issueServerCert creates a server certificate and returns its DER. It is
// the only place that says what such a certificate is like.
func issueServerCert(leaf serverLeaf, publicKey crypto.PublicKey, caCert *x509.Certificate, caKey crypto.Signer) ([]byte, error) {
	if caCert.BasicConstraintsValid && !caCert.IsCA {
		return nil, fmt.Errorf("the certificate of %s is not a CA, so it cannot sign others", caCert.Subject)
	}
	years := leaf.years
	if years <= 0 {
		years = 2
	}
	now := time.Now().UTC()
	if now.After(caCert.NotAfter) {
		return nil, fmt.Errorf("the CA expired on %s", caCert.NotAfter.Format("2006-01-02"))
	}
	template := &x509.Certificate{
		SerialNumber: newCertSerial(),
		Subject:      leaf.subject,
		DNSNames:     leaf.dnsNames,
		IPAddresses:  leaf.ips,
		NotBefore:    now,
		NotAfter:     now.AddDate(0, 0, 365*years),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if template.NotAfter.After(caCert.NotAfter) {
		template.NotAfter = caCert.NotAfter // nobody accepts it any longer than that
	}
	if leaf.keyEncipherment {
		template.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, publicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("creating server cert: %w", err)
	}
	return der, nil
}

// serverCertUpToDate reports whether the server certificate at certPath can
// keep serving: signed by the given CA, not close to expiry (30-day margin),
// with the key encipherment usage when that is asked for, and covering every
// requested hostname and IP. When it cannot, the caller
// regenerates the leaf — the CA itself always stays untouched.
func serverCertUpToDate(certPath string, caCert *x509.Certificate, hostnames []string, keyEncipherment bool) bool {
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
	if keyEncipherment && cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		return false
	}
	for _, h := range hostnames {
		if !certCoversHost(cert, h) {
			return false
		}
	}
	return true
}

// splitHostnames tells the IP addresses from the DNS names, and refuses what
// cannot go into a certificate.
func splitHostnames(hostnames []string) (dnsNames []string, ips []net.IP, err error) {
	for _, h := range hostnames {
		if h == "" {
			return nil, nil, errors.New("empty hostname")
		}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if strings.ContainsFunc(h, func(r rune) bool { return r > 127 }) {
			return nil, nil, fmt.Errorf("hostname %q is not ASCII: a certificate needs its xn-- form", h)
		}
		dnsNames = append(dnsNames, h)
	}
	return dnsNames, ips, nil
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
// margin) or is not valid yet and, when caCertPath names a readable CA, whether that CA signed
// it. Nothing is written: this is the check behind "use existing
// certificate", where problems are reported, never fixed by regenerating.
func InspectServerCert(certPath, hostname, caCertPath string) (*ServerCertInfo, error) {
	cert, err := readCertPEM(certPath)
	if err != nil {
		return nil, err
	}
	info := &ServerCertInfo{Subject: cert.Subject.CommonName, NotAfter: cert.NotAfter}
	info.Warnings, err = CheckCert(cert, CertCheck{Hostname: hostname, CAPath: caCertPath, IgnoreBadCA: true})
	if errors.Is(err, ErrBadCA) {
		err = nil // only a readable CA is checked against
	}
	if err != nil {
		return nil, err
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

// certSubject builds a certificate subject. An empty organization is left
// out instead of being written as an attribute with no value.
func certSubject(organization, commonName string) pkix.Name {
	name := pkix.Name{CommonName: commonName}
	if organization != "" {
		name.Organization = []string{organization}
	}
	return name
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
// so that the CA the caller names is the one that signs.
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

	key, err := ReadPrivateKey(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("CA key: %w", err)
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
