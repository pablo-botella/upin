package upin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serverT runs a TLS server that presents the chain, and returns its address.
func serverT(t *testing.T, leaf *issuedT, config *tls.Config, rest ...*issuedT) string {
	t.Helper()
	chain := tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}
	for _, c := range rest {
		chain.Certificate = append(chain.Certificate, c.cert.Raw)
	}
	config.Certificates = []tls.Certificate{chain}
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = config
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func TestServer(t *testing.T) {
	root := issueT(t, "Root", nil, asCA)
	middle := issueT(t, "Middle", root, asCA)
	leaf := issueT(t, "box.example.com", middle, func(c *x509.Certificate) {
		c.DNSNames = []string{"box.example.com"}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	address := serverT(t, leaf, &tls.Config{}, middle)
	list, warnings, err := CheckServer(ctx, address, "box.example.com",
		CertCheck{Hostname: "box.example.com", Roots: []*x509.Certificate{root.cert}})
	if err != nil || len(warnings) > 0 {
		t.Errorf("good server: %q, %v", warnings, err)
	}
	if len(list.Entries) != 2 || !list.Entries[0].Cert.Equal(leaf.cert) || !list.Entries[1].Cert.Equal(middle.cert) ||
		list.Entries[1].Index != 1 || list.Entries[0].Source != "server:"+address {
		t.Errorf("got %+v", list.Entries)
	}

	// Without its intermediate, and asked for another name.
	address = serverT(t, leaf, &tls.Config{})
	_, warnings, err = CheckServer(ctx, address, "",
		CertCheck{Hostname: "other.example.com", Roots: []*x509.Certificate{root.cert}})
	if err != nil || len(warnings) != 2 {
		t.Errorf("bad server: %q, %v", warnings, err)
	}

	// Servers that refuse a client without a certificate, old and new.
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		address = serverT(t, leaf, &tls.Config{ClientAuth: tls.RequireAnyClientCert, MaxVersion: version}, middle)
		if list, err := ListCertsOfServer(ctx, address, ""); err != nil || len(list.Entries) != 2 {
			t.Errorf("%s with client certificates: %v", tls.VersionName(version), err)
		}
	}
}

func TestServerErrors(t *testing.T) {
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for name, address := range map[string]string{
		"not TLS": strings.TrimPrefix(plain.URL, "http://"), "silent": silent.Addr().String(), "empty": "", "no port": "box:",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if _, err := ListCertsOfServer(ctx, address, ""); err == nil {
			t.Errorf("%s: no error", name)
		}
		cancel()
	}
}

func TestSplitAddress(t *testing.T) {
	for in, want := range map[string]string{
		"box.example.com": "box.example.com 443", "box.example.com:8443": "box.example.com 8443",
		"192.0.2.1": "192.0.2.1 443", "::1": "::1 443", "[::1]": "::1 443", "[::1]:8443": "::1 8443",
	} {
		host, port, err := splitAddress(in)
		if got := host + " " + port; err != nil || got != want {
			t.Errorf("%s: got %q, %v", in, got, err)
		}
	}
}
