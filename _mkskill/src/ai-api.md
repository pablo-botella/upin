---
mkskill:
  pos: 210
  in: ai*
---

## API

```go
type CertGenOptions struct {
    CertsDir, Organization, CAName, Hostname string
    CAYears, ServerYears  int                  // defaults 10 and 2
    CACertPath, CAKeyPath string               // CA in PEM files
    CACert *x509.Certificate; CAKey crypto.Signer // CA in memory; wins over the paths
    ServerCertName string                      // default "server"
    ForceServer, Overwrite bool
}
type CertPaths struct {
    CACert, CAKey, ServerCert, ServerKey string
    CACreated, ServerCreated bool
}
var ErrCertExists error
func GenerateCerts(opts CertGenOptions) (*CertPaths, error)

type ServerCertInfo struct { Subject string; NotAfter time.Time; Warnings []string }
func InspectServerCert(certPath, hostname, caCertPath string) (*ServerCertInfo, error)

func LoadTLSFromPFX(path, password string) (tls.Certificate, error)

func InstallCATrustStore(caCertPath string) error
func RemoveCATrustStore(caCertPath string) error
func IsCATrusted(caCertPath string) bool
func CheckCATrusted(caCertPath string) error   // nil = trusted, else the reason

type CertStoreResult struct { Thumbprint, Subject string }
func BrowseCertStore() (*CertStoreResult, error)     // server certificates
func BrowseCertStoreCA() (*CertStoreResult, error)   // CAs with private key

type CertExportResult struct { PfxPath, Password string }
var ErrInvalidThumbprint error
func ExportCertFromStore(thumbprint, tempPrefix string) (*CertExportResult, error)
func (r *CertExportResult) Cleanup()
func LoadCAFromStore(thumbprint string) (*x509.Certificate, crypto.Signer, error)
```

- `GenerateCerts` is meant to be called on every start or setup run:
  it reuses what is there. It **never regenerates a CA** and reissues
  the server certificate only when it is signed by another CA, issued
  for another hostname or within 30 days of expiry. Check
  `CACreated` / `ServerCreated` to know what happened.
- `ForceServer` without `Overwrite` fails with `ErrCertExists`
  (`errors.Is`) when the server files exist.
- CA precedence: `CACert`+`CAKey`, then `CACertPath`+`CAKeyPath`, then
  `CertsDir/ca.crt`+`ca.key`, then a new CA. With an in-memory CA only
  `ca.crt` is written and `CertPaths.CAKey` is empty; with CA files
  nothing is copied and `CertPaths` points at the given files.
- `Organization` and `CAName` have no defaults in the package: an
  empty value produces an empty field in the certificate. Always set
  them. `Hostname` may be a DNS name or an IP; `127.0.0.1` is always
  added.
- New keys are ECDSA P-256, PEM type `EC PRIVATE KEY`. Loaded CA keys
  may be EC, PKCS#1 or PKCS#8.
- `InspectServerCert` never writes. An unreadable `caCertPath` is
  skipped silently, not reported.
- `InstallCATrustStore` and `RemoveCATrustStore` need elevation and
  shell out (`certutil`, `security`, `update-ca-certificates`). On
  Linux the file name derives from the certificate thumbprint, so
  remove needs the same certificate file that was installed.
- `IsCATrusted` returns a plain bool: a missing file, a parse failure,
  an expired certificate and an untrusted CA are all `false`. Use
  `CheckCATrusted` when the reason matters. Both ask the platform
  verifier through `crypto/x509` with the system roots and run no
  external program; on Windows and macOS the machine and current-user
  stores both count.
- Store functions are Windows-only and run PowerShell. The browse ones
  return `nil, nil` on other systems, when the dialog is cancelled and
  when no certificate qualifies; a failure to run the dialog is an
  error, never `nil, nil`. The returned thumbprint is 40 upper-case
  hexadecimal digits.
- `ExportCertFromStore` and `LoadCAFromStore` return an error off
  Windows and need an exportable private key. A thumbprint may carry
  spaces or colons and be in either case; anything that is not 40
  hexadecimal digits fails with `ErrInvalidThumbprint` (`errors.Is`)
  before PowerShell runs. Values reach the script through the
  environment, never spliced into its text. Always `defer Cleanup()`
  after `ExportCertFromStore`: the PFX holds the key. Its file name is
  unique per call.
- The command's exit status is `1` for errors and for negative
  answers alike (`inspect` warnings, `trust-status` untrusted,
  `store-browse` nothing picked), `2` for usage errors.
