package upin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// CAOptions configures CreateCA.
type CAOptions struct {
	Dir          string // output folder, created with mode 0700
	Name         string // base name of the files; default "ca" gives ca.crt and ca.key
	Organization string // X.509 Organization, optional
	CommonName   string // needed unless Organization is set
	Years        int    // validity in years, default 10
}

// CAFiles holds the paths of the files CreateCA wrote.
type CAFiles struct {
	Cert string
	Key  string
}

// CreateCA creates a self-signed certificate authority and writes its
// certificate and its private key. If either file is already there it fails
// with ErrCertExists: a CA that clients trust has to stay the same, so there
// is no option to replace one.
//
// GenerateCerts signs with this CA when it is given the two files.
func CreateCA(opts CAOptions) (*CAFiles, error) {
	if opts.Organization == "" && opts.CommonName == "" {
		return nil, errors.New("CommonName or Organization is required to create a CA: its subject cannot be empty")
	}
	if err := os.MkdirAll(opts.Dir, 0700); err != nil {
		return nil, fmt.Errorf("creating the output folder: %w", err)
	}
	name := opts.Name
	if name == "" {
		name = "ca"
	}
	files := &CAFiles{
		Cert: filepath.Join(opts.Dir, name+".crt"),
		Key:  filepath.Join(opts.Dir, name+".key"),
	}
	if _, _, err := mintCA(files, opts.Organization, opts.CommonName, opts.Years); err != nil {
		return nil, err
	}
	return files, nil
}

// mintCA creates a CA and writes it to files that must not exist yet. It
// leaves both files or none.
func mintCA(files *CAFiles, organization, commonName string, years int) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	for _, p := range []string{files.Cert, files.Key} {
		if _, err := os.Lstat(p); err == nil {
			return nil, nil, fmt.Errorf("%w: %s", ErrCertExists, p)
		}
	}
	if years <= 0 {
		years = 10
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating CA key: %w", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          newCertSerial(),
		Subject:               certSubject(organization, commonName),
		NotBefore:             now,
		NotAfter:              now.AddDate(0, 0, 365*years),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("creating CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling key: %w", err)
	}
	if err := writeNewPEM(files.Key, "EC PRIVATE KEY", keyDER); err != nil {
		return nil, nil, err
	}
	if err := writeNewPEM(files.Cert, "CERTIFICATE", certDER); err != nil {
		os.Remove(files.Key) // just written by this call
		return nil, nil, err
	}
	return cert, key, nil
}

// writeNewPEM writes a PEM file that must not exist yet (ErrCertExists when
// it does), and leaves nothing behind when it fails half way.
func writeNewPEM(path, blockType string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %s", ErrCertExists, path)
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	err = pem.Encode(f, &pem.Block{Type: blockType, Bytes: data})
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}
