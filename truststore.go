package upin

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// InstallCATrustStore installs a CA certificate into the operating system's
// trust store. This operation requires elevated privileges (administrator on
// Windows, root/sudo on macOS and Linux); without them it changes nothing
// and returns ErrNotElevated.
func InstallCATrustStore(caCertPath string) error {
	if _, err := os.Stat(caCertPath); err != nil {
		return fmt.Errorf("CA certificate not found: %s", caCertPath)
	}

	var install func(string) error
	switch runtime.GOOS {
	case "windows":
		install = installCATrustStoreWindows
	case "darwin":
		install = installCATrustStoreDarwin
	case "linux":
		install = installCATrustStoreLinux
	default:
		return fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
	}
	if !IsElevated() {
		return ErrNotElevated
	}
	return install(caCertPath)
}

func installCATrustStoreWindows(caCertPath string) error {
	cmd := exec.Command("certutil", "-addstore", "-f", "Root", caCertPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil failed: %s — %w", string(output), err)
	}
	return nil
}

func installCATrustStoreDarwin(caCertPath string) error {
	cmd := exec.Command("security", "add-trusted-cert",
		"-d", "-r", "trustRoot",
		"-k", "/Library/Keychains/System.keychain",
		caCertPath,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("security add-trusted-cert failed: %s — %w", string(output), err)
	}
	return nil
}

// linuxTrustPath returns where the CA lands in the Linux trust directory.
// The file name comes from the certificate thumbprint, so installing and
// removing agree on it without the caller having to name anything.
func linuxTrustPath(caCertPath string) (string, error) {
	thumb, err := caThumbprint(caCertPath)
	if err != nil {
		return "", err
	}
	return "/usr/local/share/ca-certificates/upin-" + strings.ToLower(thumb[:16]) + ".crt", nil
}

// caThumbprint returns the SHA-1 thumbprint of the first certificate in a
// PEM file, as upper-case hexadecimal.
func caThumbprint(caCertPath string) (string, error) {
	data, err := os.ReadFile(caCertPath)
	if err != nil {
		return "", fmt.Errorf("reading CA certificate: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", fmt.Errorf("cannot decode PEM from %s", caCertPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parsing certificate: %w", err)
	}
	thumbprint := sha1.Sum(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(thumbprint[:])), nil
}

func installCATrustStoreLinux(caCertPath string) error {
	dest, err := linuxTrustPath(caCertPath)
	if err != nil {
		return err
	}

	data, err := os.ReadFile(caCertPath)
	if err != nil {
		return fmt.Errorf("reading CA certificate: %w", err)
	}

	if err := os.WriteFile(dest, data, 0644); err != nil {
		return fmt.Errorf("copying CA certificate to %s: %w", dest, err)
	}

	cmd := exec.Command("update-ca-certificates")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("update-ca-certificates failed: %s — %w", string(output), err)
	}
	return nil
}

// RemoveCATrustStore removes a CA certificate from the operating system's
// trust store. It needs the same privileges as InstallCATrustStore and
// returns ErrNotElevated without them. This is a best-effort operation;
// errors are returned but callers may choose to ignore them.
func RemoveCATrustStore(caCertPath string) error {
	if _, err := os.Stat(caCertPath); err != nil {
		return fmt.Errorf("CA certificate not found: %s", caCertPath)
	}

	var remove func(string) error
	switch runtime.GOOS {
	case "windows":
		remove = removeCATrustStoreWindows
	case "darwin":
		remove = removeCATrustStoreDarwin
	case "linux":
		remove = removeCATrustStoreLinux
	default:
		return fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
	}
	if !IsElevated() {
		return ErrNotElevated
	}
	return remove(caCertPath)
}

func removeCATrustStoreWindows(caCertPath string) error {
	hexThumb, err := caThumbprint(caCertPath)
	if err != nil {
		return err
	}

	cmd := exec.Command("certutil", "-delstore", "Root", hexThumb)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil -delstore failed: %s — %w", string(output), err)
	}
	return nil
}

func removeCATrustStoreDarwin(caCertPath string) error {
	cmd := exec.Command("security", "remove-trusted-cert", "-d", caCertPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("security remove-trusted-cert failed: %s — %w", string(output), err)
	}
	return nil
}

func removeCATrustStoreLinux(caCertPath string) error {
	dest, err := linuxTrustPath(caCertPath)
	if err != nil {
		return err
	}
	if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing CA certificate %s: %w", dest, err)
	}

	cmd := exec.Command("update-ca-certificates")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("update-ca-certificates failed: %s — %w", string(output), err)
	}
	return nil
}

// IsCATrusted reports whether the operating system trusts the CA
// certificate at the given path. It is CheckCATrusted without the reason.
func IsCATrusted(caCertPath string) bool {
	return CheckCATrusted(caCertPath) == nil
}

// CheckCATrusted returns nil when the operating system trusts the CA
// certificate at the given path, and the reason when it does not: the file
// cannot be read, it holds no certificate, the certificate is outside its
// validity period or no trusted root backs it.
//
// The answer comes from the certificate verifier of the platform, reached
// through crypto/x509 with the system roots; no external program is run.
// On Windows and macOS that is the verifier of the system itself, so the
// stores of the machine and of the current user both count.
func CheckCATrusted(caCertPath string) error {
	cert, err := readCertPEM(caCertPath)
	if err != nil {
		return err
	}
	// Roots is left nil on purpose: that selects the system roots. Any
	// extended key usage is accepted, the question being trust in the CA,
	// not fitness for one purpose.
	_, err = cert.Verify(x509.VerifyOptions{
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}
