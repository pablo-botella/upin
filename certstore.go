package certkit

import (
	"bytes"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

// CertStoreResult holds the result of a certificate store selection.
type CertStoreResult struct {
	Thumbprint string
	Subject    string
}

// The browse scripts print one line: "thumbprint|subject" for a selection,
// "EMPTY" when no certificate qualifies, nothing when the dialog is
// cancelled. Any failure goes to stderr as one line with a non-zero exit
// status.

const browseServerScript = `$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    Add-Type -AssemblyName System.Security

    # Check both LocalMachine and CurrentUser stores
    $allCerts = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection

    foreach ($loc in @("LocalMachine","CurrentUser")) {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", $loc)
        try {
            $store.Open("ReadOnly")
            foreach ($cert in $store.Certificates) {
                if (-not $cert.HasPrivateKey) { continue }
                if ($cert.NotAfter -lt (Get-Date)) { continue }
                foreach ($ext in $cert.Extensions) {
                    if ($ext -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
                        foreach ($oid in $ext.EnhancedKeyUsages) {
                            if ($oid.Value -eq "1.3.6.1.5.5.7.3.1") {
                                [void]$allCerts.Add($cert)
                            }
                        }
                    }
                }
            }
            $store.Close()
        } catch {}
    }

    if ($allCerts.Count -eq 0) {
        Write-Output "EMPTY"
        exit 0
    }

    $selected = [System.Security.Cryptography.X509Certificates.X509Certificate2UI]::SelectFromCollection(
        $allCerts,
        "Select Server Certificate",
        "Choose a certificate with Server Authentication purpose for HTTPS:",
        [System.Security.Cryptography.X509Certificates.X509SelectionFlag]::SingleSelection
    )

    if ($selected.Count -gt 0) {
        Write-Output ($selected[0].Thumbprint + "|" + $selected[0].Subject)
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}`

const browseCAScript = `$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    Add-Type -AssemblyName System.Security

    $allCerts = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    $seen = @{}

    foreach ($loc in @("LocalMachine","CurrentUser")) {
        foreach ($storeName in @("My","Root","CA")) {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, $loc)
            try {
                $store.Open("ReadOnly")
                foreach ($cert in $store.Certificates) {
                    if (-not $cert.HasPrivateKey) { continue }
                    if ($cert.NotAfter -lt (Get-Date)) { continue }
                    if ($seen.ContainsKey($cert.Thumbprint)) { continue }
                    foreach ($ext in $cert.Extensions) {
                        if ($ext -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
                            if ($ext.CertificateAuthority) {
                                [void]$allCerts.Add($cert)
                                $seen[$cert.Thumbprint] = $true
                            }
                        }
                    }
                }
                $store.Close()
            } catch {}
        }
    }

    if ($allCerts.Count -eq 0) {
        Write-Output "EMPTY"
        exit 0
    }

    $selected = [System.Security.Cryptography.X509Certificates.X509Certificate2UI]::SelectFromCollection(
        $allCerts,
        "Select Certificate Authority",
        "Choose a CA with private key to sign the server certificate:",
        [System.Security.Cryptography.X509Certificates.X509SelectionFlag]::SingleSelection
    )

    if ($selected.Count -gt 0) {
        Write-Output ($selected[0].Thumbprint + "|" + $selected[0].Subject)
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}`

// BrowseCertStore opens the Windows certificate store dialog filtered for
// Server Authentication certificates with private keys.
//
// It returns nil with no error when the user cancels the dialog or no
// suitable certificate exists, and an error when the dialog could not be
// run or answered something unexpected. On other systems it returns nil
// with no error.
func BrowseCertStore() (*CertStoreResult, error) {
	return browseStore(browseServerScript)
}

// BrowseCertStoreCA opens the Windows certificate store dialog filtered for
// certificate authorities (CA certificates) that carry a private key, i.e.
// authorities this machine can SIGN with. Searches My, Root and CA stores of
// both LocalMachine and CurrentUser.
//
// It returns nil with no error when the user cancels the dialog or no
// suitable CA exists, and an error when the dialog could not be run or
// answered something unexpected. On other systems it returns nil with no
// error.
func BrowseCertStoreCA() (*CertStoreResult, error) {
	return browseStore(browseCAScript)
}

// browseStore runs one of the browse scripts and reads its answer.
func browseStore(script string) (*CertStoreResult, error) {
	if runtime.GOOS != "windows" {
		return nil, nil
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.Command("powershell", "-NoProfile", "-STA", "-Command", script)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("browsing certificate store: %s", msg)
		}
		return nil, fmt.Errorf("browsing certificate store: %w", err)
	}
	return parseBrowseOutput(stdout.String())
}

// parseBrowseOutput turns the line printed by a browse script into a
// result: nil for a cancelled dialog or an empty list, an error for
// anything that is not "thumbprint|subject".
func parseBrowseOutput(out string) (*CertStoreResult, error) {
	line := strings.TrimSpace(strings.TrimPrefix(out, string(rune(0xFEFF))))
	if line == "" || line == "EMPTY" {
		return nil, nil
	}

	thumbprint, subject, ok := strings.Cut(line, "|")
	if !ok {
		return nil, fmt.Errorf("browsing certificate store: unexpected answer %q", line)
	}
	thumbprint, err := normalizeThumbprint(thumbprint)
	if err != nil {
		return nil, fmt.Errorf("browsing certificate store: %w", err)
	}

	return &CertStoreResult{
		Thumbprint: thumbprint,
		Subject:    strings.TrimSpace(subject),
	}, nil
}
