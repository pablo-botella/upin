package upin

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// CSROptions configures CreateCSR.
type CSROptions struct {
	Dir          string // output folder, created with mode 0700
	Name         string // base name of the files; default "server" gives server.csr and server.key
	Organization string // X.509 Organization, optional

	// Hostnames are the DNS names and IP addresses asked for, at least one,
	// and no other is added. The first one is also the CommonName.
	Hostnames []string

	// KeyPath signs the request with the private key of this PEM file
	// instead of the one in Dir, and then no key is written.
	KeyPath string

	Overwrite bool // replace an existing request file; a key is never replaced
}

// CSRFiles holds the paths of a request and of its private key.
type CSRFiles struct {
	CSR        string
	Key        string
	KeyCreated bool // a new private key was written
}

// CreateCSR creates a certificate signing request, to be signed by whoever
// holds the CA: the private key stays here. The key is the one in KeyPath,
// or the one already in Dir (asking again with the same key is how a
// certificate is renewed), or a new one. An existing key is never replaced.
//
// An existing request file makes it fail with ErrCertExists unless
// Overwrite is set.
func CreateCSR(opts CSROptions) (*CSRFiles, error) {
	if len(opts.Hostnames) == 0 {
		return nil, errors.New("Hostnames needs at least one name to create a request")
	}
	dnsNames, ips, err := splitHostnames(opts.Hostnames)
	if err != nil {
		return nil, err
	}
	name := opts.Name
	if name == "" {
		name = "server"
	}
	files := &CSRFiles{
		CSR: filepath.Join(opts.Dir, name+".csr"),
		Key: filepath.Join(opts.Dir, name+".key"),
	}
	if _, err := os.Lstat(files.CSR); err == nil && !opts.Overwrite {
		return nil, fmt.Errorf("%w: %s", ErrCertExists, files.CSR)
	}

	var key crypto.Signer
	var newKeyDER []byte
	if opts.KeyPath != "" {
		files.Key = opts.KeyPath
	}
	if _, err := os.Lstat(files.Key); err == nil || opts.KeyPath != "" {
		if key, err = ReadPrivateKey(files.Key); err != nil {
			return nil, err
		}
	} else {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating key: %w", err)
		}
		if newKeyDER, err = x509.MarshalECPrivateKey(ecKey); err != nil {
			return nil, fmt.Errorf("marshaling key: %w", err)
		}
		key = ecKey
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     certSubject(opts.Organization, opts.Hostnames[0]),
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}, key)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	if err := os.MkdirAll(opts.Dir, 0700); err != nil {
		return nil, fmt.Errorf("creating the output folder: %w", err)
	}
	if newKeyDER != nil {
		if err := writeNewPEM(files.Key, "EC PRIVATE KEY", newKeyDER); err != nil {
			return nil, err
		}
		files.KeyCreated = true
	}
	write := writeNewPEM
	if opts.Overwrite {
		write = writePEM
	}
	if err := write(files.CSR, "CERTIFICATE REQUEST", der); err != nil {
		if files.KeyCreated {
			os.Remove(files.Key) // just written by this call
		}
		return nil, err
	}
	return files, nil
}

// CSRInfo is what a request says, ready to print. Nothing in it is a
// judgment: that is CheckCSR.
type CSRInfo struct {
	Subject      string   `json:"subject"` // full distinguished name
	CommonName   string   `json:"commonName"`
	Organization string   `json:"organization"`
	Names        []string `json:"names"`        // DNS names and IP addresses asked for
	KeyAlgorithm string   `json:"keyAlgorithm"` // "ECDSA P-256", "RSA 2048", "Ed25519"
	Extensions   []string `json:"extensions"`   // what else it asks for, by name
}

// ReadCSR extracts what a request file says, also what would not be granted
// when signing it. The file is PEM or DER.
func ReadCSR(csrPath string) (*x509.CertificateRequest, *CSRInfo, error) {
	data, err := os.ReadFile(csrPath)
	if err != nil {
		return nil, nil, err
	}
	csr, err := parseCSR(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", csrPath, err)
	}
	info := &CSRInfo{
		Subject:      csr.Subject.String(),
		CommonName:   csr.Subject.CommonName,
		Organization: strings.Join(csr.Subject.Organization, ", "),
		Names:        csrNames(csr),
		KeyAlgorithm: publicKeyName(csr.PublicKey, csr.PublicKeyAlgorithm),
		Extensions:   []string{},
	}
	for _, a := range csrAsks(csr) {
		info.Extensions = append(info.Extensions, a.name)
	}
	return csr, info, nil
}

func parseCSR(data []byte) (*x509.CertificateRequest, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	der := data
	if block, rest := pem.Decode(data); block != nil {
		for ; block != nil; block, rest = pem.Decode(rest) {
			// The second spelling is the one of old Microsoft tools.
			if block.Type == "CERTIFICATE REQUEST" || block.Type == "NEW CERTIFICATE REQUEST" {
				break
			}
		}
		if block == nil {
			return nil, errors.New("no certificate request found")
		}
		der = block.Bytes
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("not a certificate request that can be read: %w", err)
	}
	return csr, nil
}

func csrNames(csr *x509.CertificateRequest) []string {
	names := append([]string{}, csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

// CheckCSR validates a request and returns what does not add up, as plain
// English sentences. An empty result means it can be signed as it is and
// nothing it asks for is left out.
func CheckCSR(csr *x509.CertificateRequest) []string {
	var warnings []string
	if err := csr.CheckSignature(); err != nil {
		warnings = append(warnings, fmt.Sprintf("its signature is not valid, so it does not prove who holds the key: %v", err))
	}
	if len(csrNames(csr)) == 0 {
		warnings = append(warnings, "it asks for no DNS name or IP address")
	}
	for _, a := range csrAsks(csr) {
		if a.refused != "" {
			warnings = append(warnings, "it asks for "+a.refused+", which is not granted")
		}
	}
	return warnings
}

// csrAsk is one thing a request asks for besides its subject and names.
type csrAsk struct {
	name    string
	refused string // the part SignCSR does not grant, "" when there is none
}

var (
	oidSubjectKeyID     = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtKeyUsage      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidServerAuth       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
)

// The usages a request may ask for, by identifier.
var extKeyUsageOIDs = []struct {
	oid  asn1.ObjectIdentifier
	name string
}{
	{oidServerAuth, "server authentication"},
	{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}, "client authentication"},
	{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}, "code signing"},
	{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}, "email protection"},
	{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}, "time stamping"},
	{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}, "OCSP signing"},
	{asn1.ObjectIdentifier{2, 5, 29, 37, 0}, "any"},
}

func csrAsks(csr *x509.CertificateRequest) []csrAsk {
	var asks []csrAsk
	if len(csr.EmailAddresses) > 0 {
		s := "email addresses (" + strings.Join(csr.EmailAddresses, ", ") + ")"
		asks = append(asks, csrAsk{s, s})
	}
	if len(csr.URIs) > 0 {
		var uris []string
		for _, u := range csr.URIs {
			uris = append(uris, u.String())
		}
		s := "URIs (" + strings.Join(uris, ", ") + ")"
		asks = append(asks, csrAsk{s, s})
	}
	for _, ext := range csr.Extensions {
		switch {
		case ext.Id.Equal(oidSubjectAltName):
			// the names, listed apart
		case ext.Id.Equal(oidSubjectKeyID):
			asks = append(asks, csrAsk{name: "subject key identifier"})
		case ext.Id.Equal(oidBasicConstraints):
			asks = append(asks, askBasicConstraints(ext.Value))
		case ext.Id.Equal(oidKeyUsage):
			asks = append(asks, askKeyUsage(ext.Value))
		case ext.Id.Equal(oidExtKeyUsage):
			asks = append(asks, askExtKeyUsage(ext.Value))
		default:
			s := "extension " + ext.Id.String()
			asks = append(asks, csrAsk{s, s})
		}
	}
	return asks
}

func askBasicConstraints(value []byte) csrAsk {
	var bc struct {
		IsCA    bool `asn1:"optional"`
		PathLen int  `asn1:"optional,default:-1"`
	}
	if _, err := asn1.Unmarshal(value, &bc); err != nil {
		return csrAsk{"basic constraints (unreadable)", "unreadable basic constraints"}
	}
	if bc.IsCA {
		return csrAsk{"basic constraints (CA)", "being a CA"}
	}
	return csrAsk{name: "basic constraints (not a CA)"}
}

func askKeyUsage(value []byte) csrAsk {
	var bits asn1.BitString
	if _, err := asn1.Unmarshal(value, &bits); err != nil {
		return csrAsk{"key usage (unreadable)", "an unreadable key usage"}
	}
	var all, refused []string
	for i, u := range keyUsageNames { // in the order of the bits
		if bits.At(i) == 0 {
			continue
		}
		all = append(all, u.name)
		switch u.usage {
		case x509.KeyUsageDigitalSignature:
		case x509.KeyUsageKeyEncipherment:
			refused = append(refused, u.name+" (an option when signing)")
		default:
			refused = append(refused, u.name)
		}
	}
	return newCSRAsk("key usage", all, refused)
}

func askExtKeyUsage(value []byte) csrAsk {
	var oids []asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(value, &oids); err != nil {
		return csrAsk{"extended key usage (unreadable)", "an unreadable extended key usage"}
	}
	var all, refused []string
	for _, oid := range oids {
		name := oid.String()
		for _, u := range extKeyUsageOIDs {
			if u.oid.Equal(oid) {
				name = u.name
			}
		}
		all = append(all, name)
		if !oid.Equal(oidServerAuth) {
			refused = append(refused, name)
		}
	}
	return newCSRAsk("extended key usage", all, refused)
}

func newCSRAsk(kind string, all, refused []string) csrAsk {
	a := csrAsk{name: kind + " (" + strings.Join(all, ", ") + ")"}
	if len(refused) > 0 {
		a.refused = "the " + kind + " " + strings.Join(refused, ", ")
	}
	return a
}

// SignOptions configures SignCSR.
type SignOptions struct {
	CSRPath string
	OutPath string // certificate file; default: the request path with the extension .crt

	// The CA that signs: PEM files, or in memory, which wins.
	CACertPath string
	CAKeyPath  string
	CACert     *x509.Certificate
	CAKey      crypto.Signer

	Years int // validity in years, default 2; never beyond the expiry of the CA

	// Hostnames, when set, are the names the certificate is issued for,
	// instead of the ones in the request. The first one is its CommonName.
	Hostnames []string

	Overwrite bool // replace an existing certificate file

	// KeyEncipherment also grants that key usage, which some servers with an
	// RSA key need for old clients.
	KeyEncipherment bool
}

// SignCSR issues the server certificate a request asks for, signed by the
// given CA, and returns the path it was written to. The request asks and
// the authority decides: only its public key, common name, organization,
// DNS names and IP addresses are taken, and any other thing it asks for,
// such as being a CA, is left out (CheckCSR tells).
//
// A request whose signature is not valid is refused. An existing
// certificate file makes it fail with ErrCertExists unless Overwrite is set.
func SignCSR(opts SignOptions) (certPath string, err error) {
	csr, _, err := ReadCSR(opts.CSRPath)
	if err != nil {
		return "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return "", fmt.Errorf("%s: the signature of the request is not valid: %w", opts.CSRPath, err)
	}

	leaf := serverLeaf{
		subject:         pkix.Name{CommonName: csr.Subject.CommonName, Organization: csr.Subject.Organization},
		dnsNames:        csr.DNSNames,
		ips:             csr.IPAddresses,
		years:           opts.Years,
		keyEncipherment: opts.KeyEncipherment,
	}
	if len(opts.Hostnames) > 0 {
		if leaf.dnsNames, leaf.ips, err = splitHostnames(opts.Hostnames); err != nil {
			return "", err
		}
		leaf.subject.CommonName = opts.Hostnames[0]
	}
	if len(leaf.dnsNames)+len(leaf.ips) == 0 {
		return "", fmt.Errorf("%s: the request asks for no DNS name or IP address, and no Hostnames were given", opts.CSRPath)
	}

	out := opts.OutPath
	if out == "" {
		out = strings.TrimSuffix(opts.CSRPath, filepath.Ext(opts.CSRPath)) + ".crt"
	}
	if info, err := os.Stat(out); err == nil {
		// Overwrite is about an old certificate, never about the input.
		for _, in := range []string{opts.CSRPath, opts.CACertPath, opts.CAKeyPath} {
			if other, err := os.Stat(in); err == nil && os.SameFile(info, other) {
				return "", fmt.Errorf("%s is an input of this operation and cannot be its output", out)
			}
		}
		if !opts.Overwrite {
			return "", fmt.Errorf("%w: %s", ErrCertExists, out)
		}
	}

	caCert, caKey := opts.CACert, opts.CAKey
	if caCert == nil || caKey == nil {
		if opts.CACertPath == "" || opts.CAKeyPath == "" {
			return "", errors.New("a CA is required to sign: its certificate and its private key")
		}
		if caCert, caKey, err = loadCA(opts.CACertPath, opts.CAKeyPath); err != nil {
			return "", fmt.Errorf("loading provided CA: %w", err)
		}
	}

	der, err := issueServerCert(leaf, csr.PublicKey, caCert, caKey)
	if err != nil {
		return "", err
	}
	write := writeNewPEM
	if opts.Overwrite {
		write = writePEM
	}
	if err := write(out, "CERTIFICATE", der); err != nil {
		return "", err
	}
	return out, nil
}

// ReadNamesFile reads the "names" field of a JSON file, a list of DNS names
// and IP addresses, for the Hostnames of SignOptions. Any other field is
// ignored, so the JSON of a CSRInfo will do.
func ReadNamesFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var content struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(textToUTF8(data), &content); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(content.Names) == 0 {
		return nil, fmt.Errorf("%s: no names in its \"names\" field", path)
	}
	if _, _, err := splitHostnames(content.Names); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return content.Names, nil
}

// textToUTF8 removes the byte order mark of a text, and converts it when it
// says UTF-16: that is what a redirection writes in Windows PowerShell.
func textToUTF8(data []byte) []byte {
	if rest, ok := bytes.CutPrefix(data, []byte{0xEF, 0xBB, 0xBF}); ok {
		return rest
	}
	little := bytes.HasPrefix(data, []byte{0xFF, 0xFE})
	if !little && !bytes.HasPrefix(data, []byte{0xFE, 0xFF}) {
		return data
	}
	var units []uint16
	for b := data[2:]; len(b) >= 2; b = b[2:] {
		if little {
			units = append(units, uint16(b[0])|uint16(b[1])<<8)
		} else {
			units = append(units, uint16(b[1])|uint16(b[0])<<8)
		}
	}
	return []byte(string(utf16.Decode(units)))
}

// ReadPrivateKey reads the first private key of a PEM file: EC, PKCS#1 or
// PKCS#8. An encrypted key is an error.
func ReadPrivateKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading key: %w", err)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue // openssl puts an EC PARAMETERS block in front
		}
		if block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["DEK-Info"] != "" {
			return nil, fmt.Errorf("%s: the private key is encrypted, which is not supported", path)
		}
		key, err := parsePrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return key, nil
	}
	return nil, fmt.Errorf("%s: no PEM private key found", path)
}
