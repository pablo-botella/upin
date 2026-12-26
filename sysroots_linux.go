package upin

import (
	"os"
	"strings"
)

// The places of crypto/x509, one per family of distributions.
var (
	rootFiles = []string{
		"/etc/ssl/certs/ca-certificates.crt",                // Debian, Arch
		"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora
		"/etc/ssl/ca-bundle.pem",                            // SUSE
		"/etc/pki/tls/cacert.pem",                           // others
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // Red Hat
		"/etc/ssl/cert.pem",                                 // Alpine
	}
	rootDirs = []string{
		"/etc/ssl/certs",
		"/etc/pki/tls/certs",
	}
)

func listSystemRoots() (*CertList, error) {
	files, dirs := rootFiles, rootDirs
	if f := os.Getenv("SSL_CERT_FILE"); f != "" {
		files = []string{f}
	}
	if d := os.Getenv("SSL_CERT_DIR"); d != "" {
		dirs = strings.Split(d, ":")
	}
	return listRootFiles(files, dirs)
}
