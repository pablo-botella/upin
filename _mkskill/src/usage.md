---
mkskill:
  pos: 20
  in: readme
---

## Generating certificates

`GenerateCerts` writes into `CertsDir` and returns the paths, telling
which files this call created:

| File | Content |
|---|---|
| `ca.crt`, `ca.key` | the CA, only when it lives in `CertsDir` |
| `server.crt`, `server.key` | the server certificate (`ServerCertName` changes the base name) |

Keys are ECDSA P-256. The CA lasts 10 years and the server certificate
2 unless `CAYears` and `ServerYears` say otherwise. The server
certificate covers `Hostname` (a DNS name or an IP address) plus
`127.0.0.1`.

Calling it again is safe, and that is the point:

- **The CA is never regenerated.** A CA that clients already trust has
  to stay the same.
- **The server certificate is reissued only when it stopped being
  good**: signed by another CA, issued for another hostname, or within
  30 days of expiring. Otherwise the files are left alone and
  `ServerCreated` is false.
- `ForceServer` issues a new one regardless. Existing files then make
  the call fail with `ErrCertExists` unless `Overwrite` is set.

### Where the CA comes from

The first that applies wins:

| Option | CA used | What lands in `CertsDir` |
|---|---|---|
| `CACert` + `CAKey` | in memory, for instance from `LoadCAFromStore` | `ca.crt` only; the key never touches the disk |
| `CACertPath` + `CAKeyPath` | PEM files, any name, EC or RSA | nothing; the files stay where they are |
| neither | the one already in `CertsDir`, or a new one | `ca.crt` and `ca.key` |

## Inspecting a certificate

```go
info, err := certkit.InspectServerCert("certs/server.crt", "box.example.com", "certs/ca.crt")
for _, w := range info.Warnings { ... }
```

Reports the subject, the expiry date and what does not add up: expired
or about to, not covering the hostname, not signed by the given CA.
Nothing is written. The hostname and the CA path are optional.

## The system trust store

```go
certkit.InstallCATrustStore("certs/ca.crt")
certkit.RemoveCATrustStore("certs/ca.crt")
certkit.IsCATrusted("certs/ca.crt")      // bool
certkit.CheckCATrusted("certs/ca.crt")   // nil when trusted, else the reason
```

Installing and removing need elevated privileges. They run the tool of
each system: `certutil` on Windows, `security` on macOS,
`update-ca-certificates` on Linux, where the file is copied as
`/usr/local/share/ca-certificates/certkit-<thumbprint>.crt`.

The trust check runs no external program: it asks the certificate
verifier of the platform, through `crypto/x509` and the system roots.
An expired certificate counts as not trusted.

## PKCS#12

`LoadTLSFromPFX(path, password)` returns a `tls.Certificate` with the
key, the leaf and the intermediate certificates, leaf first. It reads
both the legacy encodings and the modern ones (PBES2/AES).

## The Windows certificate store

Windows only; on other systems the browse functions return nothing and
the export ones an error.

- `BrowseCertStore()` and `BrowseCertStoreCA()` open the system dialog
  to pick a server certificate, or a CA able to sign, and return its
  thumbprint and subject. A cancelled dialog, or no certificate to
  offer, is `nil, nil`; a dialog that could not be run is an error.
- `ExportCertFromStore(thumbprint, tempPrefix)` writes the certificate
  and its key to a temporary PFX with a random password. Call
  `Cleanup()` on the result. The thumbprint may be written with spaces
  or colons, in either case; one that is not 40 hexadecimal digits is
  refused with `ErrInvalidThumbprint`.
- `LoadCAFromStore(thumbprint)` does the export, reads the CA and its
  key into memory and removes the file, ready for `CACert` and `CAKey`.

The private key has to be exportable. These functions run PowerShell.
