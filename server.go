package upin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
)

// ListCertsOfServer connects to a running TLS server and lists the chain it
// presents, its own certificate first. Nothing is verified and nothing is
// sent: it also has to show a chain that is expired or comes from a private
// CA. Whether it is any good is the question of CheckServer.
//
// address is "host" or "host:port", 443 by default. serverName is the name
// asked for in the handshake, the host by default. The deadline is the one
// of ctx; without one, the system decides when to give up.
func ListCertsOfServer(ctx context.Context, address, serverName string) (*CertList, error) {
	host, port, err := splitAddress(address)
	if err != nil {
		return nil, err
	}
	if serverName == "" {
		serverName = host
	}
	target := net.JoinHostPort(host, port)

	var chain []*x509.Certificate
	dialer := &tls.Dialer{Config: &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,             // only to read the chain; no data is exchanged
		MinVersion:         tls.VersionTLS10, // an old server also has a certificate to show
		VerifyConnection: func(state tls.ConnectionState) error {
			chain = state.PeerCertificates
			return nil
		},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err == nil {
		conn.Close()
	}
	// A server that wants a client certificate may end the handshake, but
	// only after showing its own.
	if len(chain) == 0 {
		if err == nil {
			err = errNoCertificate
		}
		return nil, fmt.Errorf("%s: %w", target, err)
	}
	list := &CertList{}
	for i, cert := range chain {
		list.Entries = append(list.Entries, CertEntry{Cert: cert, Source: "server:" + target, Index: i})
	}
	return list, nil
}

// CheckServer reads the chain a running server presents and checks its first
// certificate, with the rest added to the intermediates of check. The result
// is the one of CheckCert, together with the chain. As there, the hostname
// and the trust are only looked at when check asks for them.
func CheckServer(ctx context.Context, address, serverName string, check CertCheck) (*CertList, []string, error) {
	list, err := ListCertsOfServer(ctx, address, serverName)
	if err != nil {
		return nil, nil, err
	}
	intermediates := append([]*x509.Certificate(nil), check.Intermediates...)
	for _, e := range list.Entries[1:] {
		intermediates = append(intermediates, e.Cert)
	}
	check.Intermediates = intermediates
	warnings, err := CheckCert(list.Entries[0].Cert, check)
	return list, warnings, err
}

// splitAddress reads "host", "host:port" and the same with an IPv6 address,
// in brackets when there is a port.
func splitAddress(address string) (host, port string, err error) {
	host, port = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]"), "443"
	if net.ParseIP(host) == nil && strings.Contains(address, ":") {
		if host, port, err = net.SplitHostPort(address); err != nil {
			return "", "", fmt.Errorf("invalid server address: %w", err)
		}
	}
	if host == "" || port == "" {
		return "", "", fmt.Errorf("invalid server address %q", address)
	}
	return host, port, nil
}
