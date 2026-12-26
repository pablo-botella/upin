package upin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"unicode"
)

// ErrInvalidThumbprint is returned when a certificate thumbprint is not the
// 40 hexadecimal digits of a SHA-1 hash.
var ErrInvalidThumbprint = errors.New("invalid certificate thumbprint")

// CertExportResult holds the path and password for an exported PFX file.
type CertExportResult struct {
	PfxPath  string
	Password string
}

// normalizeThumbprint returns a thumbprint as 40 upper-case hexadecimal
// digits. It accepts the forms a thumbprint is usually copied in: with
// spaces or colons between the bytes, in either case, and with the invisible
// direction marks the Windows certificate dialog puts around it. Anything
// else is ErrInvalidThumbprint.
func normalizeThumbprint(s string) (string, error) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsSpace(r), r == ':':
			// separators
		case r == 0x200E, r == 0x200F, r == 0xFEFF:
			// invisible marks picked up when copying from a dialog
		case r >= '0' && r <= '9', r >= 'A' && r <= 'F':
			b.WriteRune(r)
		case r >= 'a' && r <= 'f':
			b.WriteRune(r - 'a' + 'A')
		default:
			return "", fmt.Errorf("%w: unexpected character %q", ErrInvalidThumbprint, r)
		}
	}
	switch n := b.Len(); {
	case n == 0:
		return "", fmt.Errorf("%w: it is empty", ErrInvalidThumbprint)
	case n != 40:
		return "", fmt.Errorf("%w: %d hexadecimal digits, 40 expected", ErrInvalidThumbprint, n)
	}
	return b.String(), nil
}

// exportScript receives its three values through the environment, never
// spliced into the text, and reports any failure as one line on stderr with
// a non-zero exit status.
const exportScript = `$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $thumbprint = $env:UPIN_THUMBPRINT
    $password = $env:UPIN_PFX_PASSWORD
    $pfxPath = $env:UPIN_PFX_PATH

    $cert = $null         # the copy that carries the private key
    $publicOnly = $false  # a copy without one was seen

    # Search My (server certs) plus Root/CA (authorities) in both locations.
    # The same certificate may sit in several stores, and only one copy
    # carries the key (a CA: public in Root, with its key in My), so the
    # search goes on until that copy turns up.
    foreach ($loc in @("LocalMachine","CurrentUser")) {
        foreach ($storeName in @("My","Root","CA")) {
            if ($cert) { break }
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, $loc)
            try {
                $store.Open("ReadOnly")
                foreach ($found in $store.Certificates) {
                    if ($found.Thumbprint -ne $thumbprint) { continue }
                    if ($found.HasPrivateKey) { $cert = $found; break }
                    $publicOnly = $true
                }
                $store.Close()
            } catch {}
        }
    }

    if (-not $cert) {
        if ($publicOnly) {
            [Console]::Error.WriteLine("certificate $thumbprint does not have a private key")
            exit 3
        }
        [Console]::Error.WriteLine("certificate $thumbprint not found in the My, Root or CA stores of LocalMachine or CurrentUser")
        exit 2
    }

    $bytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password)
    [System.IO.File]::WriteAllBytes($pfxPath, $bytes)
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}`

// ExportCertFromStore exports a certificate (with private key) from the
// Windows Certificate Store as a temporary PFX file. The certificate is
// located by thumbprint in the My, Root and CA stores of both LocalMachine
// and CurrentUser; when it sits in several of them, the copy that carries
// the private key is the one exported. The thumbprint may carry spaces or
// colons and be in either case; one that is not 40 hexadecimal digits is
// refused with ErrInvalidThumbprint before anything runs.
//
// tempPrefix starts the name of the temporary file (e.g. "myapp-cert"); the
// rest of the name is unique to the call. The file is protected by a random
// password, returned in the result.
//
// The caller MUST call Cleanup() on the result when done to remove the
// temporary PFX file.
//
// This function is Windows-only; it returns an error on other platforms.
func ExportCertFromStore(thumbprint, tempPrefix string) (*CertExportResult, error) {
	if runtime.GOOS != "windows" {
		return nil, fmt.Errorf("certificate store export is only available on Windows")
	}

	thumbprint, err := normalizeThumbprint(thumbprint)
	if err != nil {
		return nil, err
	}

	pwdBytes := make([]byte, 16)
	if _, err := rand.Read(pwdBytes); err != nil {
		return nil, fmt.Errorf("generating random password: %w", err)
	}
	password := hex.EncodeToString(pwdBytes)

	// A file of its own for this call: no clash between simultaneous exports
	// and no name another process could have guessed.
	f, err := os.CreateTemp("", tempPrefix+"-*.pfx")
	if err != nil {
		return nil, fmt.Errorf("creating temporary PFX file: %w", err)
	}
	pfxPath := f.Name()
	f.Close()

	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", exportScript)
	cmd.Env = append(os.Environ(),
		"UPIN_THUMBPRINT="+thumbprint,
		"UPIN_PFX_PASSWORD="+password,
		"UPIN_PFX_PATH="+pfxPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		os.Remove(pfxPath)
		output := strings.TrimSpace(string(out))
		if output != "" {
			return nil, fmt.Errorf("exporting certificate from store: %s", output)
		}
		return nil, fmt.Errorf("exporting certificate from store: %w", err)
	}

	if info, err := os.Stat(pfxPath); err != nil || info.Size() == 0 {
		os.Remove(pfxPath)
		return nil, fmt.Errorf("exporting certificate from store: no PFX data was written to %s", pfxPath)
	}

	return &CertExportResult{
		PfxPath:  pfxPath,
		Password: password,
	}, nil
}

// Cleanup removes the temporary PFX file.
func (r *CertExportResult) Cleanup() {
	if r != nil && r.PfxPath != "" {
		os.Remove(r.PfxPath)
	}
}
