package upin

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestCreateCA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "folder")
	opts := CAOptions{Dir: dir, Organization: "Example", CommonName: "Example CA", Years: 3}
	files, err := CreateCA(opts)
	if err != nil {
		t.Fatal(err)
	}
	if files.Cert != filepath.Join(dir, "ca.crt") || files.Key != filepath.Join(dir, "ca.key") {
		t.Fatalf("paths %+v", files)
	}
	cert, key, err := loadCA(files.Cert, files.Key)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.IsCA || cert.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("IsCA = %v, KeyUsage = %v", cert.IsCA, cert.KeyUsage)
	}
	if got := cert.Subject.String(); got != "CN=Example CA,O=Example" {
		t.Errorf("subject %q", got)
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got != 3*365*24*time.Hour {
		t.Errorf("validity %v", got)
	}
	warnings, err := CheckCert(cert, CertCheck{Key: key, Roots: []*x509.Certificate{cert}})
	if err != nil || len(warnings) > 0 {
		t.Errorf("the new CA does not add up: %q, %v", warnings, err)
	}

	// A second call replaces nothing.
	before := [][]byte{readFileT(t, files.Cert), readFileT(t, files.Key)}
	if _, err := CreateCA(opts); !errors.Is(err, ErrCertExists) {
		t.Fatalf("second call: %v, want ErrCertExists", err)
	}
	after := [][]byte{readFileT(t, files.Cert), readFileT(t, files.Key)}
	if !slices.EqualFunc(before, after, slices.Equal) {
		t.Fatal("the CA changed on the second call")
	}

	// GenerateCerts signs with it when it is given the two files.
	p, err := GenerateCerts(CertGenOptions{
		CertsDir: t.TempDir(), Hostnames: []string{"box.example.com"}, CACertPath: files.Cert, CAKeyPath: files.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := parseCertFile(t, p.ServerCert).CheckSignatureFrom(cert); err != nil {
		t.Error(err)
	}

	// Another name in the same folder is another CA.
	opts.Name = "second"
	if files, err = CreateCA(opts); err != nil || filepath.Base(files.Key) != "second.key" {
		t.Errorf("another name: %+v, %v", files, err)
	}
}

func TestCreateCAEmptySubject(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	if _, err := CreateCA(CAOptions{Dir: dir}); err == nil {
		t.Fatal("a CA was created with an empty subject")
	}
	if fileExists(dir) || len(globT(t, dir)) > 0 {
		t.Fatal("files written by a refused call")
	}
}

// One file of the two is enough for CreateCA to refuse, and it stays as it
// was: what is there may be the only copy of a key. GenerateCerts does not
// look at it.
func TestHalfCAIsNotReplaced(t *testing.T) {
	for _, name := range []string{"ca.crt", "ca.key"} {
		dir := t.TempDir()
		path := writeT(t, dir, name, []byte("precious"))
		_, errCreate := CreateCA(CAOptions{Dir: dir, CommonName: "CA"})
		_, errGenerate := GenerateCerts(CertGenOptions{CertsDir: dir, Hostnames: []string{"x"}})
		if !errors.Is(errCreate, ErrCertExists) || !errors.Is(errGenerate, ErrNoCA) {
			t.Errorf("%s: got %v and %v, want ErrCertExists and ErrNoCA", name, errCreate, errGenerate)
		}
		if string(readFileT(t, path)) != "precious" || len(globT(t, dir)) != 1 {
			t.Errorf("%s: the folder changed: %v", name, globT(t, dir))
		}
	}
}

// The certificate is issued for what was asked and nothing else, and it is
// kept while it covers every name asked for.
func TestGenerateCertsHostnames(t *testing.T) {
	ca := caT(t)
	opts := CertGenOptions{CertsDir: t.TempDir(), CACertPath: ca.Cert, CAKeyPath: ca.Key}
	generate := func(names ...string) (*x509.Certificate, bool) {
		t.Helper()
		opts.Hostnames = names
		p, err := GenerateCerts(opts)
		if err != nil {
			t.Fatal(err)
		}
		return parseCertFile(t, p.ServerCert), p.ServerCreated
	}

	cert, _ := generate("box.example.com", "192.168.1.20", "*.lan.example.com", "fd00::5")
	if cert.Subject.CommonName != "box.example.com" {
		t.Errorf("CommonName %q", cert.Subject.CommonName)
	}
	if !slices.Equal(cert.DNSNames, []string{"box.example.com", "*.lan.example.com"}) {
		t.Errorf("DNS names %q", cert.DNSNames)
	}
	want := []net.IP{net.ParseIP("192.168.1.20"), net.ParseIP("fd00::5")}
	if !slices.EqualFunc(cert.IPAddresses, want, net.IP.Equal) {
		t.Errorf("addresses %v, want %v", cert.IPAddresses, want)
	}

	if _, created := generate("fd00::5", "*.lan.example.com", "192.168.1.20", "box.example.com"); created {
		t.Error("reissued for the same names in another order")
	}
	if _, created := generate("192.168.1.20"); created {
		t.Error("reissued although every name asked for is covered")
	}
	if _, created := generate("box.example.com", "127.0.0.1"); !created {
		t.Error("kept although one of the names is not covered")
	}
	if cert, _ := generate("10.0.0.5"); len(cert.DNSNames) > 0 || len(cert.IPAddresses) != 1 {
		t.Errorf("only an address asked for, issued for %s", certNames(cert))
	}
}

func TestGenerateCertsBadHostnames(t *testing.T) {
	ca := caT(t)
	for _, names := range [][]string{{""}, {"box.example.com", ""}, {"ca\u00f1a.example.com"}} {
		dir := t.TempDir()
		if _, err := GenerateCerts(CertGenOptions{CertsDir: dir, CACertPath: ca.Cert, CAKeyPath: ca.Key, Hostnames: names}); err == nil {
			t.Errorf("%q accepted", names)
		}
		if left := globT(t, dir); len(left) > 0 {
			t.Errorf("%q: files written by a refused call: %v", names, left)
		}
	}
}

func globT(t *testing.T, dir string) []string {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name())
	}
	return names
}

// A CA in memory never takes the place of the one that lives in the folder.
func TestMemoryCAKeepsTheOneInTheFolder(t *testing.T) {
	other := issueT(t, "Other CA", nil, asCA)
	files := caT(t)
	before := readT(t, files.Cert)
	opts := CertGenOptions{
		CertsDir: filepath.Dir(files.Cert), Hostnames: []string{"box.example.com"},
		CACert: other.cert, CAKey: other.key,
	}
	if _, err := GenerateCerts(opts); !errors.Is(err, ErrCertExists) {
		t.Errorf("got %v, want ErrCertExists", err)
	}
	if !bytes.Equal(before, readT(t, files.Cert)) {
		t.Error("the CA certificate was replaced")
	}
	opts.CertsDir = t.TempDir()
	for range 2 { // the ca.crt it wrote itself is no obstacle
		if _, err := GenerateCerts(opts); err != nil {
			t.Error(err)
		}
	}
}

// GenerateCerts signs with the CA it is given and with no other: it creates
// none, and the one that lives in the folder does not count.
func TestGenerateCertsNeedsCA(t *testing.T) {
	ca := caT(t)
	memory := issueT(t, "Memory CA", nil, asCA)
	names := []string{"box.example.com"}
	missing := filepath.Join(t.TempDir(), "certs")
	for name, opts := range map[string]CertGenOptions{
		"nothing":        {CertsDir: missing, Hostnames: names},
		"only the cert":  {CertsDir: missing, Hostnames: names, CACertPath: ca.Cert},
		"only the key":   {CertsDir: missing, Hostnames: names, CAKeyPath: ca.Key},
		"half in memory": {CertsDir: missing, Hostnames: names, CACert: memory.cert},
		"in the folder":  {CertsDir: filepath.Dir(ca.Cert), Hostnames: names},
	} {
		if _, err := GenerateCerts(opts); !errors.Is(err, ErrNoCA) {
			t.Errorf("%s: got %v, want ErrNoCA", name, err)
		}
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Error("a refused call created the folder")
	}
	if left := globT(t, filepath.Dir(ca.Cert)); len(left) != 2 {
		t.Errorf("the folder of the CA changed: %v", left)
	}
}
