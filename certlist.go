package upin

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CertEntry is one certificate found somewhere.
type CertEntry struct {
	Cert   *x509.Certificate // never nil
	Source string            // where it was found: "file:<path>"
	Index  int               // position among the certificates of the source, from 0
	HasKey bool              // the source also holds the private key of this certificate
}

// Thumbprint returns the SHA-1 of the certificate as 40 upper-case
// hexadecimal digits, which is how Windows identifies it.
func (e CertEntry) Thumbprint() string { return sha1Hex(e.Cert) }

// Fingerprint returns the SHA-256 of the certificate as 64 upper-case
// hexadecimal digits.
func (e CertEntry) Fingerprint() string { return sha256Hex(e.Cert) }

// CertList is what a listing returns: the certificates found, and what was
// there and could not be read. A problem never looks like "nothing there".
type CertList struct {
	Entries []CertEntry
	Skipped []CertSkipped
}

// CertSkipped is something a listing found and could not read.
type CertSkipped struct {
	Source string
	Err    error
}

// maxCertFileSize is the size above which ListCertsInDir does not look into
// a file: no certificate file is that big.
const maxCertFileSize = 1 << 20

var (
	errNoCertificate = errors.New("no certificate found")
)

// ErrNeedsPassword is returned by ListCertsInFile for a PKCS#12 file. Test
// it with errors.Is. github.com/pablo-botella/upinpfx reads those.
var ErrNeedsPassword = errors.New("PKCS#12 file, which needs a password")

// ListCertsInFile lists the certificates of a file. The content decides how
// it is read, not the extension: PEM with one or more certificates, or DER.
// PEM blocks of other types are passed over, except that a private key sets
// HasKey on the certificate it belongs to. An encrypted key is not looked
// into, so it does not set it.
//
// A file without any certificate is an error. A certificate that is there
// and cannot be read goes to Skipped, and the rest are still listed.
func ListCertsInFile(path string) (*CertList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	list, err := parseCerts(data, "file:"+path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return list, nil
}

// ListCertsInDir lists the certificates in the files of a folder, without
// going into its subfolders. Files that hold no certificate, and those over
// 1 MiB, are passed over in silence: such a folder also has keys and notes.
// Files that cannot be read and PKCS#12 files, which need a password, go to
// Skipped. A folder without certificates gives an empty list, not an error.
func ListCertsInDir(dir string) (*CertList, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	list := &CertList{}
	for _, f := range files {
		path := filepath.Join(dir, f.Name())
		source := "file:" + path
		// Stat follows links: the certificate folders of Linux are made of them.
		info, err := os.Stat(path)
		if err != nil {
			list.Skipped = append(list.Skipped, CertSkipped{source, err})
			continue
		}
		if !info.Mode().IsRegular() || info.Size() > maxCertFileSize {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			list.Skipped = append(list.Skipped, CertSkipped{source, err})
			continue
		}
		found, err := parseCerts(data, source)
		if errors.Is(err, errNoCertificate) && hasPFXExtension(path) {
			err = ErrNeedsPassword
		}
		switch {
		case errors.Is(err, errNoCertificate):
			continue
		case err != nil:
			list.Skipped = append(list.Skipped, CertSkipped{source, err})
		default:
			list.Entries = append(list.Entries, found.Entries...)
			list.Skipped = append(list.Skipped, found.Skipped...)
		}
	}
	return list, nil
}

// parseCerts reads the certificates of a PEM or DER file. It returns
// errNoCertificate when there is none and ErrNeedsPassword for PKCS#12.
func parseCerts(data []byte, source string) (*CertList, error) {
	// Some Windows editors put a byte order mark in front of the text, and
	// the PEM decoder would then miss the first block.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	if block, _ := pem.Decode(data); block != nil || bytes.Contains(data, pemCertBegin) {
		return parsePEMCerts(data, source)
	}
	cert, err := x509.ParseCertificate(data)
	switch {
	case err == nil:
		return &CertList{Entries: []CertEntry{{Cert: cert, Source: source}}}, nil
	case looksLikePFX(data):
		return nil, ErrNeedsPassword
	case looksLikeDERCert(data):
		return &CertList{Skipped: []CertSkipped{{source, err}}}, nil
	}
	return nil, errNoCertificate
}

var pemCertBegin = []byte("-----BEGIN CERTIFICATE-----")

func parsePEMCerts(data []byte, source string) (*CertList, error) {
	list := &CertList{}
	var keys []crypto.Signer
	decoded := 0 // certificate blocks, readable or not
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				err = fmt.Errorf("certificate %d of the file: %w", decoded+1, err)
				list.Skipped = append(list.Skipped, CertSkipped{source, err})
			} else {
				list.Entries = append(list.Entries, CertEntry{Cert: cert, Source: source, Index: decoded})
			}
			decoded++
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			if key, err := parsePrivateKey(block.Bytes); err == nil {
				keys = append(keys, key)
			}
		}
	}
	// The decoder passes over a damaged block without a word.
	if damaged := bytes.Count(data, pemCertBegin) - decoded; damaged > 0 {
		err := fmt.Errorf("damaged PEM: %d certificate block(s) cannot be decoded", damaged)
		list.Skipped = append(list.Skipped, CertSkipped{source, err})
	}
	if len(list.Entries) == 0 && len(list.Skipped) == 0 {
		return nil, errNoCertificate
	}
	for i := range list.Entries {
		for _, key := range keys {
			if ok, err := keyMatchesCert(list.Entries[i].Cert, key); err == nil && ok {
				list.Entries[i].HasKey = true
			}
		}
	}
	return list, nil
}

// keyMatchesCert reports whether key is the private key of the certificate.
// The error says the two cannot be compared.
func keyMatchesCert(cert *x509.Certificate, key crypto.PrivateKey) (bool, error) {
	private, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return false, fmt.Errorf("unsupported private key type %T", key)
	}
	public, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false, fmt.Errorf("unsupported public key in the certificate: %s", keyAlgorithm(cert))
	}
	return public.Equal(private.Public()), nil
}

func hasPFXExtension(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".pfx" || ext == ".p12"
}

// looksLikePFX reports whether data has the outer shape of a PKCS#12 file.
func looksLikePFX(data []byte) bool {
	var pfx struct {
		Version  int
		AuthSafe struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue `asn1:"optional"`
		}
		MacData asn1.RawValue `asn1:"optional"`
	}
	_, err := asn1.Unmarshal(data, &pfx)
	return err == nil && pfx.Version == 3
}

// looksLikeDERCert reports whether data has the outer shape of a certificate
// and is not one of the other two things that share it, a request and a
// revocation list. It tells a certificate that crypto/x509 refuses from a
// file that never was one.
func looksLikeDERCert(data []byte) bool {
	var signed struct {
		Content   asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(data, &signed); err != nil {
		return false
	}
	if _, err := x509.ParseCertificateRequest(data); err == nil {
		return false
	}
	_, err := x509.ParseRevocationList(data)
	return err != nil
}

func sha1Hex(cert *x509.Certificate) string {
	return fmt.Sprintf("%X", sha1.Sum(cert.Raw))
}

func sha256Hex(cert *x509.Certificate) string {
	return fmt.Sprintf("%X", sha256.Sum256(cert.Raw))
}
