package upin

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func caT(t *testing.T) *CAFiles {
	t.Helper()
	files, err := CreateCA(CAOptions{Dir: t.TempDir(), CommonName: "Test CA"})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func csrT(t *testing.T, opts CSROptions) *CSRFiles {
	t.Helper()
	files, err := CreateCSR(opts)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func readT(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// rawCSRT writes a request made from a template, for what CreateCSR never asks.
func rawCSRT(t *testing.T, template *x509.CertificateRequest) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return writeT(t, t.TempDir(), "other.csr",
		pem.EncodeToMemory(&pem.Block{Type: "NEW CERTIFICATE REQUEST", Bytes: der})), key
}

func marshalT(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCSRRoundTrip(t *testing.T) {
	ca := caT(t)
	dir := t.TempDir()
	names := []string{"box.example.com", "192.0.2.5", "2001:db8::1"}
	files := csrT(t, CSROptions{Dir: dir, Organization: "Example", Hostnames: names})
	if !files.KeyCreated {
		t.Error("KeyCreated is false for a new key")
	}

	csr, info, err := ReadCSR(files.CSR)
	if err != nil {
		t.Fatal(err)
	}
	want := &CSRInfo{
		Subject:      "CN=box.example.com,O=Example",
		CommonName:   "box.example.com",
		Organization: "Example",
		Names:        names,
		KeyAlgorithm: "ECDSA P-256",
		Extensions:   []string{},
	}
	if !reflect.DeepEqual(info, want) {
		t.Errorf("got %+v, want %+v", info, want)
	}
	if w := CheckCSR(csr); len(w) > 0 {
		t.Errorf("unexpected warnings: %q", w)
	}

	out, err := SignCSR(SignOptions{CSRPath: files.CSR, CACertPath: ca.Cert, CAKeyPath: ca.Key})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "server.crt"); out != want {
		t.Errorf("written to %s, want %s", out, want)
	}
	cert, err := readCertPEM(out)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ReadPrivateKey(files.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		w, err := CheckCert(cert, CertCheck{Hostname: name, CAPath: ca.Cert, Key: key})
		if err != nil || len(w) > 0 {
			t.Errorf("%s: %q, %v", name, w, err)
		}
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature || cert.IsCA {
		t.Errorf("usage %v, CA %v", cert.KeyUsage, cert.IsCA)
	}
}

func TestCreateCSRFiles(t *testing.T) {
	dir := t.TempDir()
	opts := CSROptions{Dir: dir, Name: "web", Hostnames: []string{"box.example.com"}}
	files := csrT(t, opts)
	key, csr := readT(t, files.Key), readT(t, files.CSR)

	if _, err := CreateCSR(opts); !errors.Is(err, ErrCertExists) {
		t.Errorf("got %v, want ErrCertExists", err)
	}
	if !bytes.Equal(csr, readT(t, files.CSR)) {
		t.Error("the request was replaced without Overwrite")
	}

	opts.Overwrite = true
	opts.Hostnames = []string{"new.example.com"}
	if again := csrT(t, opts); again.KeyCreated {
		t.Error("KeyCreated is true for a key that was there")
	}
	if !bytes.Equal(key, readT(t, files.Key)) {
		t.Error("the key was replaced")
	}
	if bytes.Equal(csr, readT(t, files.CSR)) {
		t.Error("the request was not replaced with Overwrite")
	}
}

func TestCreateCSRWithKeyPath(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeT(t, t.TempDir(), "my.key", keyPEM(t, rsaKey))
	dir := t.TempDir()
	files := csrT(t, CSROptions{Dir: dir, Hostnames: []string{"box.example.com"}, KeyPath: keyPath})
	if files.Key != keyPath || files.KeyCreated {
		t.Errorf("got %+v", files)
	}
	if got := globT(t, dir); len(got) != 1 {
		t.Errorf("files written: %v", got)
	}
	csr, _, err := ReadCSR(files.CSR)
	if err != nil {
		t.Fatal(err)
	}
	if !rsaKey.PublicKey.Equal(csr.PublicKey) {
		t.Error("the request does not carry the given key")
	}
}

func TestCreateCSRErrors(t *testing.T) {
	junk := writeT(t, t.TempDir(), "junk.key", []byte("not a key"))
	for name, opts := range map[string]CSROptions{
		"no names":      {},
		"empty name":    {Hostnames: []string{""}},
		"missing key":   {Hostnames: []string{"a.example.com"}, KeyPath: junk + ".missing"},
		"not a key":     {Hostnames: []string{"a.example.com"}, KeyPath: junk},
		"not ASCII":     {Hostnames: []string{"\u00f1.example.com"}},
		"second is bad": {Hostnames: []string{"a.example.com", ""}},
	} {
		opts.Dir = filepath.Join(t.TempDir(), "out")
		if _, err := CreateCSR(opts); err == nil {
			t.Errorf("%s: no error", name)
		}
		if fileExists(filepath.Join(opts.Dir, "server.key")) {
			t.Errorf("%s: a key was left behind", name)
		}
	}
}

// A request may ask for anything; only a server certificate comes out.
func TestSignCSRAsksForMore(t *testing.T) {
	ca := caT(t)
	path, key := rawCSRT(t, &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "box.example.com"},
		DNSNames:       []string{"box.example.com"},
		EmailAddresses: []string{"someone@example.com"},
		ExtraExtensions: []pkix.Extension{
			{Id: oidBasicConstraints, Value: marshalT(t, struct{ IsCA bool }{true})},
			{Id: oidKeyUsage, Value: marshalT(t, asn1.BitString{Bytes: []byte{0xA4}, BitLength: 6})},
			{Id: oidExtKeyUsage, Value: marshalT(t, []asn1.ObjectIdentifier{oidServerAuth, {1, 3, 6, 1, 5, 5, 7, 3, 2}})},
			{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}},
		},
	})
	csr, info, err := ReadCSR(path)
	if err != nil {
		t.Fatal(err)
	}
	wantExt := []string{
		"email addresses (someone@example.com)",
		"basic constraints (CA)",
		"key usage (digital signature, key encipherment, certificate signing)",
		"extended key usage (server authentication, client authentication)",
		"extension 1.2.3.4",
	}
	if !reflect.DeepEqual(info.Extensions, wantExt) {
		t.Errorf("got %q, want %q", info.Extensions, wantExt)
	}
	all := strings.Join(CheckCSR(csr), "\n")
	for _, s := range []string{"being a CA", "certificate signing", "client authentication", "1.2.3.4", "someone@"} {
		if !strings.Contains(all, s) {
			t.Errorf("no warning about %q in:\n%s", s, all)
		}
	}
	if strings.Contains(all, "server authentication") || strings.Contains(all, "digital signature") {
		t.Errorf("warns about what is granted:\n%s", all)
	}

	out, err := SignCSR(SignOptions{CSRPath: path, CACertPath: ca.Cert, CAKeyPath: ca.Key, KeyEncipherment: true})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := readCertPEM(out)
	if err != nil {
		t.Fatal(err)
	}
	if cert.IsCA || len(cert.EmailAddresses) > 0 || len(cert.ExtKeyUsage) != 1 ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Errorf("granted more than it should: %+v", DescribeCert(cert))
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Error("the certificate does not carry the key of the request")
	}
}

func TestSignCSRTampered(t *testing.T) {
	ca := caT(t)
	files := csrT(t, CSROptions{Dir: t.TempDir(), Hostnames: []string{"box.example.com"}})
	block, _ := pem.Decode(readT(t, files.CSR))
	der := bytes.Replace(block.Bytes, []byte("box.example.com"), []byte("bad.example.com"), -1)
	path := writeT(t, t.TempDir(), "bad.csr", der) // DER, on purpose

	csr, _, err := ReadCSR(path)
	if err != nil {
		t.Fatal(err)
	}
	if w := CheckCSR(csr); len(w) != 1 || !strings.Contains(w[0], "signature") {
		t.Errorf("got %q", w)
	}
	if _, err := SignCSR(SignOptions{CSRPath: path, CACertPath: ca.Cert, CAKeyPath: ca.Key}); err == nil {
		t.Error("a tampered request was signed")
	}
	if fileExists(strings.TrimSuffix(path, ".csr") + ".crt") {
		t.Error("a certificate was written")
	}
}

func TestSignCSRHostnamesReplace(t *testing.T) {
	ca := caT(t)
	files := csrT(t, CSROptions{Dir: t.TempDir(), Hostnames: []string{"old.example.com"}})
	names := []string{"new.example.com", "192.0.2.7"}
	out, err := SignCSR(SignOptions{CSRPath: files.CSR, CACertPath: ca.Cert, CAKeyPath: ca.Key, Hostnames: names})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := readCertPEM(out)
	if err != nil {
		t.Fatal(err)
	}
	if d := DescribeCert(cert); !reflect.DeepEqual(d.Names, names) || d.CommonName != names[0] {
		t.Errorf("issued for %q, common name %q", d.Names, d.CommonName)
	}
}

func TestSignCSRNoNames(t *testing.T) {
	ca := caT(t)
	path, _ := rawCSRT(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "box.example.com"}})
	opts := SignOptions{CSRPath: path, CACertPath: ca.Cert, CAKeyPath: ca.Key}
	if _, err := SignCSR(opts); err == nil {
		t.Error("a request without names was signed")
	}
	opts.Hostnames = []string{"box.example.com"}
	if _, err := SignCSR(opts); err != nil {
		t.Error(err)
	}
}

func TestSignCSROutput(t *testing.T) {
	ca := caT(t)
	files := csrT(t, CSROptions{Dir: t.TempDir(), Hostnames: []string{"box.example.com"}})
	opts := SignOptions{CSRPath: files.CSR, CACertPath: ca.Cert, CAKeyPath: ca.Key}
	out, err := SignCSR(opts)
	if err != nil {
		t.Fatal(err)
	}
	before := readT(t, out)
	if _, err := SignCSR(opts); !errors.Is(err, ErrCertExists) {
		t.Errorf("got %v, want ErrCertExists", err)
	}
	if !bytes.Equal(before, readT(t, out)) {
		t.Error("the certificate was replaced without Overwrite")
	}
	opts.Overwrite = true
	if _, err := SignCSR(opts); err != nil {
		t.Error(err)
	}
	if bytes.Equal(before, readT(t, out)) {
		t.Error("the certificate was not replaced with Overwrite")
	}
	// Overwrite never reaches the files it works from.
	for _, in := range []string{files.CSR, ca.Cert, ca.Key} {
		before := readT(t, in)
		opts.OutPath = in
		if _, err := SignCSR(opts); err == nil {
			t.Errorf("%s: written over an input", in)
		}
		if !bytes.Equal(before, readT(t, in)) {
			t.Errorf("%s: damaged", in)
		}
	}
	if _, err := SignCSR(SignOptions{CSRPath: files.CSR, OutPath: out + "2"}); err == nil {
		t.Error("signed without a CA")
	}
}

func TestSignCSRValidityOfCA(t *testing.T) {
	files := csrT(t, CSROptions{Dir: t.TempDir(), Hostnames: []string{"box.example.com"}})
	ca := issueT(t, "Short CA", nil, func(c *x509.Certificate) {
		asCA(c)
		c.NotAfter = time.Now().Add(100 * day).UTC().Truncate(time.Second)
	})
	opts := SignOptions{CSRPath: files.CSR, CACert: ca.cert, CAKey: ca.key}
	out, err := SignCSR(opts)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := readCertPEM(out)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.NotAfter.Equal(ca.cert.NotAfter) {
		t.Errorf("valid until %v, the CA until %v", cert.NotAfter, ca.cert.NotAfter)
	}

	opts.OutPath = out + "2"
	old := issueT(t, "Old CA", nil, func(c *x509.Certificate) {
		asCA(c)
		c.NotAfter = time.Now().Add(-day)
	})
	opts.CACert, opts.CAKey = old.cert, old.key
	if _, err := SignCSR(opts); err == nil {
		t.Error("signed with an expired CA")
	}
	leaf := issueT(t, "leaf", ca, func(c *x509.Certificate) { c.BasicConstraintsValid = true })
	opts.CACert, opts.CAKey = leaf.cert, leaf.key
	if _, err := SignCSR(opts); err == nil {
		t.Error("signed with a certificate that is not a CA")
	}
}

func TestReadCSRErrors(t *testing.T) {
	dir := t.TempDir()
	ca := caT(t)
	for _, path := range []string{
		filepath.Join(dir, "missing.csr"),
		writeT(t, dir, "junk.csr", []byte("junk")),
		ca.Cert,
	} {
		if _, _, err := ReadCSR(path); err == nil {
			t.Errorf("%s: no error", path)
		}
	}
}

func TestReadNamesFile(t *testing.T) {
	dir := t.TempDir()
	want := []string{"box.example.com", "192.0.2.5"}
	text, err := json.Marshal(CSRInfo{Subject: "CN=x", Names: want})
	if err != nil {
		t.Fatal(err)
	}
	utf16 := []byte{0xFF, 0xFE}
	for _, b := range text {
		utf16 = append(utf16, b, 0)
	}
	for name, data := range map[string][]byte{
		"plain": text, "bom": append([]byte{0xEF, 0xBB, 0xBF}, text...), "utf16": utf16,
	} {
		got, err := ReadNamesFile(writeT(t, dir, name+".json", data))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	for name, text := range map[string]string{
		"none": `{}`, "empty": `{"names": []}`, "blank": `{"names": [""]}`, "broken": `{"names": [`,
	} {
		if _, err := ReadNamesFile(writeT(t, dir, name+".json", []byte(text))); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestGenerateCertsKeyEncipherment(t *testing.T) {
	ca := caT(t)
	opts := CertGenOptions{CertsDir: t.TempDir(), CACertPath: ca.Cert, CAKeyPath: ca.Key, Hostnames: []string{"box.example.com"}}
	if _, err := GenerateCerts(opts); err != nil {
		t.Fatal(err)
	}
	opts.KeyEncipherment = true
	for i, created := range []bool{true, false} {
		paths, err := GenerateCerts(opts)
		if err != nil {
			t.Fatal(err)
		}
		if paths.ServerCreated != created {
			t.Errorf("call %d: %+v", i, paths)
		}
		cert, err := readCertPEM(paths.ServerCert)
		if err != nil {
			t.Fatal(err)
		}
		if cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
			t.Errorf("call %d: no key encipherment", i)
		}
	}
}
