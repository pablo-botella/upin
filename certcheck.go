package upin

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// ErrBadCA is returned when the CA file to check against is missing or does
// not hold a certificate that can be read. Test it with errors.Is.
var ErrBadCA = errors.New("CA certificate cannot be read")

const (
	day               = 24 * time.Hour
	defaultCertMargin = 30 * day
)

// CertCheck says what CheckCert has to look at. The validity period is
// always checked; everything else, only when its field is set.
type CertCheck struct {
	Hostname string // the certificate has to cover this DNS name or IP address

	// The certificate has to be signed directly by this CA: the one in CA,
	// or the first certificate of the file CAPath. CA wins over CAPath.
	CA     *x509.Certificate
	CAPath string

	// IgnoreBadCA makes the other checks go ahead when CAPath cannot be
	// read. The error is returned all the same, with their warnings.
	IgnoreBadCA bool

	// The chain of the certificate has to end in one of Roots or, with
	// SystemTrust, in a root the system trusts; with both, either is good.
	// Intermediates are extra certificates to build the chain with.
	Intermediates []*x509.Certificate
	Roots         []*x509.Certificate
	SystemTrust   bool

	Key    crypto.PrivateKey // it has to be the private key of the certificate
	Margin time.Duration     // warn when expiry is closer than this; default 30 days
}

// CheckCert returns what does not add up, as plain English sentences. An
// empty result with a nil error means the certificate is good for what was
// asked. It does not matter where the certificate came from, and nothing is
// written.
//
// The error says that a check could not be made at all, which is not the
// same as having nothing to report: a CAPath that cannot be read
// (ErrBadCA), or a Key of a type that cannot be compared. No warnings come
// with it, except for ErrBadCA under IgnoreBadCA.
func CheckCert(cert *x509.Certificate, check CertCheck) ([]string, error) {
	if cert == nil {
		return nil, errors.New("no certificate to check")
	}

	// First what can fail, so that an error never hides half a result.
	keyMatches := true
	if check.Key != nil {
		var err error
		if keyMatches, err = keyMatchesCert(cert, check.Key); err != nil {
			return nil, err
		}
	}
	ca, caName := check.CA, check.CAPath
	var badCA error
	if ca != nil {
		caName = ca.Subject.String()
	} else if check.CAPath != "" {
		if ca, badCA = readCACert(check.CAPath); badCA != nil && !check.IgnoreBadCA {
			return nil, badCA
		}
	}

	now := time.Now()
	warnings := checkDates(cert, now, check.Margin)
	if check.Hostname != "" && !certCoversHost(cert, check.Hostname) {
		warnings = append(warnings,
			fmt.Sprintf("does not cover the configured hostname %s (it is issued for %s)", check.Hostname, certNames(cert)))
	}
	if ca != nil && cert.CheckSignatureFrom(ca) != nil {
		warnings = append(warnings, "not signed by the CA "+caName+", so devices trusting that CA will reject it")
	}
	if w := checkChain(cert, check, now); w != "" {
		warnings = append(warnings, w)
	}
	if !keyMatches {
		warnings = append(warnings, "the private key does not belong to this certificate")
	}
	return warnings, badCA
}

func checkDates(cert *x509.Certificate, now time.Time, margin time.Duration) []string {
	if margin == 0 {
		margin = defaultCertMargin
	}
	var warnings []string
	if now.Before(cert.NotBefore) {
		warnings = append(warnings, "not valid until "+cert.NotBefore.Format("2006-01-02"))
	}
	switch {
	case now.After(cert.NotAfter):
		warnings = append(warnings, "expired on "+cert.NotAfter.Format("2006-01-02"))
	case now.Add(margin).After(cert.NotAfter):
		days := (margin + day - 1) / day
		warnings = append(warnings,
			fmt.Sprintf("expires on %s, less than %d days from now", cert.NotAfter.Format("2006-01-02"), days))
	}
	return warnings
}

// checkChain returns the warning about the chain, or "" when it is good or
// was not asked for. A Roots list that is empty but not nil was asked for:
// nothing can end in it.
func checkChain(cert *x509.Certificate, check CertCheck, now time.Time) string {
	if check.Roots == nil && !check.SystemTrust {
		return ""
	}
	// The dates of the certificate itself are reported on their own. The
	// chain is judged at the closest moment in which it is valid, so that an
	// expired certificate still tells whether its chain is good.
	if now.After(cert.NotAfter) {
		now = cert.NotAfter
	}
	if now.Before(cert.NotBefore) {
		now = cert.NotBefore
	}
	opts := x509.VerifyOptions{
		Intermediates: certPool(check.Intermediates),
		CurrentTime:   now,
		// The question is trust, not fitness for one purpose.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	var err error
	if check.Roots != nil {
		opts.Roots = certPool(check.Roots)
		if _, err = cert.Verify(opts); err == nil {
			return ""
		}
	}
	if !check.SystemTrust {
		return fmt.Sprintf("its chain does not end in one of the given roots: %v", err)
	}
	opts.Roots = nil // selects the system roots
	if _, err = cert.Verify(opts); err == nil {
		return ""
	}
	if check.Roots != nil {
		return fmt.Sprintf("its chain does not end in one of the given roots, nor in one the system trusts: %v", err)
	}
	return fmt.Sprintf("not trusted by the system: %v", err)
}

func certPool(certs []*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool
}

// readCACert reads the first certificate of a file. Any certificate in it
// that cannot be read makes it a bad CA file: the next one is not taken in
// its place.
func readCACert(path string) (*x509.Certificate, error) {
	list, err := ListCertsInFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadCA, err)
	}
	if len(list.Skipped) > 0 {
		return nil, fmt.Errorf("%w: %s: %w", ErrBadCA, path, list.Skipped[0].Err)
	}
	return list.Entries[0].Cert, nil
}
