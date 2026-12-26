---
name: upin
description: "upin (Utilities for Private Infrastructure and Names), a private PKI toolkit for Go: the certificate chores of a self-hosted HTTPS server — mint a private CA and the server certificate it signs, reuse both across runs, create and sign certificate requests, list, describe and check certificates from files, servers and the Windows store, manage the system trust store and edit the hosts file. Standard library only; PKCS#12 lives in github.com/pablo-botella/upinpfx and the upin command in github.com/pablo-botella/upin-cli. Use when working with github.com/pablo-botella/upin or when a Go program has to issue and install its own TLS certificates."
---

# upin — agent notes

Go package `github.com/pablo-botella/upin` (Utilities for Private
Infrastructure and Names): a private PKI toolkit, the certificate chores of
a self-hosted HTTPS server. Standard library only: `go.mod` has no
requirements, and it has to stay that way.

Layout, one file per piece:

```
ca.go           CreateCA
cert.go         GenerateCerts, InspectServerCert; issueServerCert, shared with csr.go
csr.go          CreateCSR, ReadCSR, CheckCSR, SignCSR, ReadNamesFile, ReadPrivateKey
certlist.go     ListCertsInFile, ListCertsInDir
certdescribe.go DescribeCert
certcheck.go    CheckCert
truststore.go   Install/Remove/IsCATrusted: Windows, macOS, Linux
server.go       ListCertsOfServer, CheckServer
sysroots*.go    ListSystemRoots, one file per system
storelist*.go   ListCertsInStore (Windows, through syscall)
certshow*.go    ShowCertInStore (Windows, through syscall)
hosts*.go       HostsFile: List, Set, Remove, Replace
elevate*.go     IsElevated, RunElevated, one file per system family
certstore.go    BrowseCertStore, BrowseCertStoreCA (Windows dialog)
certexport.go   ExportCertFromStore (Windows, temporary PFX)
```

What needs a dependency lives in other repositories:

```
github.com/pablo-botella/upinpfx    LoadTLSFromPFX, LoadCAFromStore (PKCS#12)
github.com/pablo-botella/upin-cli   the upin command: one subcommand per function
```

## API

```go
type CAOptions struct {
    Dir, Name string                           // default Name "ca"
    Organization, CommonName string            // at least one
    Years int                                  // default 10
}
type CAFiles struct { Cert, Key string }
func CreateCA(opts CAOptions) (*CAFiles, error)

type CertGenOptions struct {
    CertsDir, Organization string
    Hostnames []string                         // DNS names and IPs; the first is the CommonName
    ServerYears int                            // default 2
    CACertPath, CAKeyPath string               // CA in PEM files; a CA is required
    CACert *x509.Certificate; CAKey crypto.Signer // CA in memory; wins over the paths
    ServerCertName string                      // default "server"
    ForceServer, Overwrite bool
    KeyEncipherment bool                       // also grant that key usage
}
type CertPaths struct {
    CACert, CAKey, ServerCert, ServerKey string
    ServerCreated bool
}
var ErrCertExists, ErrNoCA error
func GenerateCerts(opts CertGenOptions) (*CertPaths, error)

type ServerCertInfo struct { Subject string; NotAfter time.Time; Warnings []string }
func InspectServerCert(certPath, hostname, caCertPath string) (*ServerCertInfo, error)

type CSROptions struct {
    Dir, Name, Organization string             // default Name "server"
    Hostnames []string                         // at least one; the first is the CommonName
    KeyPath   string                           // use this key; else Dir/Name.key, else a new one
    Overwrite bool                             // the request, never the key
}
type CSRFiles struct { CSR, Key string; KeyCreated bool }
func CreateCSR(opts CSROptions) (*CSRFiles, error)
type CSRInfo struct {                          // with JSON names: subject, names...
    Subject, CommonName, Organization string
    Names []string
    KeyAlgorithm string
    Extensions []string                        // what else it asks for
}
func ReadCSR(csrPath string) (*x509.CertificateRequest, *CSRInfo, error)
func CheckCSR(csr *x509.CertificateRequest) []string
type SignOptions struct {
    CSRPath, OutPath string                    // default OutPath: CSRPath with .crt
    CACertPath, CAKeyPath string
    CACert *x509.Certificate; CAKey crypto.Signer // wins over the paths
    Years int                                  // default 2
    Hostnames []string                         // instead of the names in the request
    Overwrite, KeyEncipherment bool
}
func SignCSR(opts SignOptions) (certPath string, err error)
func ReadNamesFile(path string) ([]string, error)          // {"names": [...]}
func ReadPrivateKey(path string) (crypto.Signer, error)    // PEM, not encrypted

type CertEntry struct {
    Cert   *x509.Certificate // never nil
    Source string            // "file:<path>", "server:<host:port>", "store:CurrentUser/My", "system:..."
    Index  int               // position in the source, from 0
    HasKey bool              // the source also holds its private key
}
func (e CertEntry) Thumbprint() string    // SHA-1, upper-case hexadecimal
func (e CertEntry) Fingerprint() string   // SHA-256, upper-case hexadecimal
type CertSkipped struct { Source string; Err error }
type CertList struct { Entries []CertEntry; Skipped []CertSkipped }
func ListCertsInFile(path string) (*CertList, error)
func ListCertsInDir(dir string) (*CertList, error)
var ErrNeedsPassword error                     // ListCertsInFile on a PKCS#12 file
func ListCertsOfServer(ctx context.Context, address, serverName string) (*CertList, error)
func ListSystemRoots() (*CertList, error)
type StoreLocation int                         // StoreCurrentUser, StoreLocalMachine
func ListCertsInStore(location StoreLocation, store string) (*CertList, error) // Windows
func ShowCertInStore(location StoreLocation, store, thumbprint string) error  // Windows

type CertDetails struct {
    Subject, Issuer, CommonName string
    Names []string                         // DNS names and IP addresses
    NotBefore, NotAfter time.Time
    Serial string                          // hexadecimal
    IsCA, SelfSigned bool
    KeyAlgorithm, SignatureAlgorithm string // "ECDSA P-256", "ECDSA-SHA256"
    KeyUsage, ExtKeyUsage []string
    Thumbprint, Fingerprint string
}
func DescribeCert(cert *x509.Certificate) CertDetails

type CertCheck struct {
    Hostname string
    CA *x509.Certificate; CAPath string    // direct signer; CA wins
    IgnoreBadCA bool
    Intermediates, Roots []*x509.Certificate
    SystemTrust bool
    Key crypto.PrivateKey
    Margin time.Duration                   // default 30 days
}
var ErrBadCA error
func CheckCert(cert *x509.Certificate, check CertCheck) ([]string, error)
func CheckServer(ctx context.Context, address, serverName string, check CertCheck) (*CertList, []string, error)

type HostsFile struct { Path string; Comment bool } // zero value: the file of the system
type HostsEntry struct { Address string; Names []string; Comment string; Line int }
func SystemHostsPath() string
func (h HostsFile) List() ([]HostsEntry, error)
func (h HostsFile) Set(address string, names ...string) (changed bool, err error)
func (h HostsFile) Remove(names ...string) (changed bool, err error)
func (h HostsFile) Replace(old HostsEntry, address string, names ...string) (changed bool, err error)
var ErrHostsChanged error // Replace: the line is not what old says

var ErrNotElevated, ErrElevationCancelled error
func RunElevated(exe string, args ...string) (exitCode int, err error)
func IsElevated() bool                         // only looks, never asks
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
```

- `CreateCA` never replaces a file: if the certificate or the key is
  already there it fails with `ErrCertExists`, and there is no option
  to change that. It leaves both files or none.
- `GenerateCerts` signs with the CA it is given and with no other. It
  **never creates a CA** and never picks one up from `CertsDir`:
  without `CACert`+`CAKey` or `CACertPath`+`CAKeyPath` it fails with
  `ErrNoCA` (`errors.Is`) before it creates or writes anything. Only
  `CreateCA` creates one.
- `GenerateCerts` is meant to be called on every start or setup run:
  it keeps the server certificate in place and reissues it only when
  it is signed by another CA, does not cover every one of `Hostnames`
  or is within 30 days of expiry. Check `ServerCreated` to know what
  happened.
- The server certificate never outlives the CA: its expiry is cut to the
  one of the CA. An expired CA, or a certificate that is not a CA, is an
  error instead of a useless certificate.
- `CreateCSR` never replaces a key; an existing request needs
  `Overwrite` (else `ErrCertExists`).
- `ReadCSR` extracts and does not judge; `CheckCSR` judges. `SignCSR`
  refuses a request whose signature is not valid, and grants only the
  server profile whatever it asks for; `CheckCSR` says what is left out.
  Names are the DNS names and IPs of the request: a common name alone is
  not one, and then `Hostnames` is needed. With `Hostnames`, the first
  is also the common name. It refuses to write over its own inputs.
- `ReadNamesFile` ignores other fields, so the JSON of a `CSRInfo` will
  do, and reads UTF-16 with its mark, as Windows PowerShell writes it.
- `ForceServer` without `Overwrite` fails with `ErrCertExists`
  (`errors.Is`) when the server files exist.
- CA precedence: `CACert`+`CAKey`, then `CACertPath`+`CAKeyPath`; half
  a pair counts as none. With an in-memory CA only
  `ca.crt` is written and `CertPaths.CAKey` is empty, and it fails with
  `ErrCertExists` if the folder has another CA with its key; with CA files
  nothing is copied and `CertPaths` points at the given files.
- `Organization` has no default in the package: an empty one is left
  out of the subject. `Hostnames` takes DNS names and IPs and
  nothing is added to them, `127.0.0.1` and `localhost` included; an
  empty or non-ASCII one is an error. No `Hostnames` is an error as soon
  as a server certificate has to be issued, and nothing is written
  then; a call that only keeps what is in place does not need it.
- New keys are ECDSA P-256, PEM type `EC PRIVATE KEY`. Loaded CA keys
  may be EC, PKCS#1 or PKCS#8.
- `InspectServerCert` never writes. An unreadable `caCertPath` is
  skipped silently, not reported.
- `ListCertsInFile` goes by content, not extension. No certificate at
  all is an error; one that is there and cannot be read goes to
  `Skipped`, and still counts for `Index`. `ListCertsInDir` does not
  recurse and passes over, in silence, files without a certificate and
  files over 1 MiB; PKCS#12 and unreadable files go to `Skipped`.
  Always look at `Skipped`: an empty `Entries` alone does not mean
  there was nothing. An encrypted private key does not set `HasKey`.
- `CheckCert` returns warnings for a negative answer and an error only
  when a check could not be made. Dates are always checked; every
  other check needs its field. `Roots` empty but not nil still asks
  for a chain, and fails it. With both `Roots` and `SystemTrust`,
  either is enough. Extended key usages are not checked. The chain of
  an expired certificate is judged at the end of its validity, so the
  two problems are reported apart.
- `ListCertsOfServer` verifies nothing, on purpose; that is for
  `CheckServer`, which adds the rest of the chain to `Intermediates`.
  `CheckServer` does not check the hostname or the trust unless the
  fields say so. Address: `host` or `host:port`, 443 by default.
- `ListSystemRoots` gives each certificate once. On Windows it can be
  shorter than what the system accepts: never use it to decide trust.
- `HostsFile.Replace` changes the line `old.Line` only if it still gives
  `old.Address` to `old.Names`; with no names it takes the line out. It
  is the one to use for what a user edits on a list.
- `HostsFile.Set` is idempotent and does not write when nothing changes.
  It keeps one address per family for each name and removes the others
  (commented out with `Comment`). The rest of the file stays byte by
  byte. The change is atomic and keeps the permissions of the file.
  Both `Set` and `Remove` try first and return `ErrNotElevated` only
  when the system denies it.
- `RunElevated` waits for the program. On Windows it shows the consent
  prompt, the program has no visible window and its output is lost: pass
  it a file to write to. `ErrElevationCancelled` when the user says no.
  Elsewhere it is `sudo`, with the same standard input and output.
- `ErrBadCA` (`errors.Is`): `CAPath` missing or corrupt. No warnings
  come with it unless `IgnoreBadCA` is set, and then the error is
  still returned along with them.
- `InstallCATrustStore` and `RemoveCATrustStore` need elevation (root
  on macOS and Linux). Without it they return `ErrNotElevated`
  (`errors.Is`) and run nothing; the package never elevates on its own.
  With it they shell out (`certutil`, `security`,
  `update-ca-certificates`). On
  Linux the file name derives from the certificate thumbprint, so
  remove needs the same certificate file that was installed.
- `IsCATrusted` returns a plain bool: a missing file, a parse failure,
  an expired certificate and an untrusted CA are all `false`. Use
  `CheckCATrusted` when the reason matters. Both ask the platform
  verifier through `crypto/x509` with the system roots and run no
  external program; on Windows and macOS the machine and current-user
  stores both count.
- Store functions are Windows-only. `ListCertsInStore` only reads, through
  `crypt32`; an unknown store is an error, and `HasKey` does not mean the
  key can be exported. `ShowCertInStore` opens the
  certificate dialog of Windows through `cryptui` and returns when it is
  closed; it only reads too. The others run PowerShell. The browse ones
  return `nil, nil` on other systems, when the dialog is cancelled and
  when no certificate qualifies; a failure to run the dialog is an
  error, never `nil, nil`. The returned thumbprint is 40 upper-case
  hexadecimal digits.
- `ExportCertFromStore` returns an error off Windows and needs an
  exportable private key. A certificate present in several stores is
  exported from the copy that holds the key. A thumbprint may carry
  spaces or colons and be in either case; anything that is not 40
  hexadecimal digits fails with `ErrInvalidThumbprint` (`errors.Is`)
  before PowerShell runs. Values reach the script through the
  environment, never spliced into its text. Always `defer Cleanup()`
  after `ExportCertFromStore`: the PFX holds the key. Its file name is
  unique per call.
- Reading a PFX (`LoadTLSFromPFX`) and loading a store CA into memory
  (`LoadCAFromStore`, ready for `CACert` and `CAKey`) are not here:
  they are in `github.com/pablo-botella/upinpfx`, the module that
  carries the PKCS#12 dependency. The `upin` command is in
  `github.com/pablo-botella/upin-cli`.
