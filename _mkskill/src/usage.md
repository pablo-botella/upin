---
mkskill:
  pos: 20
  in: readme
---

## Creating a CA

```go
files, err := upin.CreateCA(upin.CAOptions{Dir: "certs", CommonName: "Example CA"})
// files.Cert: certs/ca.crt, files.Key: certs/ca.key
```

`Name` changes the base name of the files, `Years` the validity (10 by
default), and `CommonName` or `Organization` is needed. If either file
is already there the call fails with `ErrCertExists`: a CA is never
replaced. This is the only call that creates a CA: `GenerateCerts`
signs with it when it is given the two files.

## Generating certificates

`GenerateCerts` issues a server certificate signed by the CA it is
given. It never creates a CA and never looks for one in `CertsDir`:
without one the call fails with `ErrNoCA`. It writes into `CertsDir`
and returns the paths, telling whether this call issued the
certificate:

| File | Content |
|---|---|
| `ca.crt` | the certificate of the CA, only when the CA is given in memory |
| `server.crt`, `server.key` | the server certificate (`ServerCertName` changes the base name) |

Keys are ECDSA P-256. The server certificate lasts 2 years unless
`ServerYears` says otherwise. It covers the `Hostnames`, DNS names and IP addresses, and
nothing else: to reach the server as `127.0.0.1` too, add it to the
list. Issuing one without any is an error. It never outlives the CA that
signs it, and `KeyEncipherment` adds that key usage, which some servers
with an RSA key need for old clients. An empty `Organization` is
left out of the certificate.

Calling it again is safe, and that is the point:

- **The CA is never touched.** A CA that clients already trust has to
  stay the same, and this call only reads the one it is given.
- **The server certificate is reissued only when it stopped being
  good**: signed by another CA, not covering every one of the
  `Hostnames`, without the key encipherment usage when it is asked for,
  or within 30 days of expiring. Otherwise the files are left alone and
  `ServerCreated` is false.
- `ForceServer` issues a new one regardless. Existing files then make
  the call fail with `ErrCertExists` unless `Overwrite` is set.

### Where the CA comes from

It has to be named, one way or the other; the first that applies wins:

| Option | CA used | What lands in `CertsDir` |
|---|---|---|
| `CACert` + `CAKey` | in memory, e.g. from `upinpfx.LoadCAFromStore` | `ca.crt` only; the key never touches the disk |
| `CACertPath` + `CAKeyPath` | PEM files, any name, EC or RSA | nothing; the files stay where they are |
| neither | none: the call fails with `ErrNoCA` | nothing |

## Certificate requests

When the private key has to stay with whoever asks, the certificate is
made in two steps: they create a request, and the CA signs it.

```go
// where the key lives
files, err := upin.CreateCSR(upin.CSROptions{
    Dir:       "certs",
    Hostnames: []string{"box.example.com"},
})
// files.CSR: certs/server.csr, files.Key: certs/server.key

// where the CA lives
csr, info, err := upin.ReadCSR("server.csr") // what it says
warnings := upin.CheckCSR(csr)               // what does not add up
path, err := upin.SignCSR(upin.SignOptions{
    CSRPath:    "server.csr",
    CACertPath: "certs/ca.crt",
    CAKeyPath:  "certs/ca.key",
})
```

- **Creating.** The key is the one in `KeyPath`, or the one already in
  `Dir`, or a new one. An existing key is never replaced; an existing
  request, only with `Overwrite`.
- **Signing.** The request asks and the authority decides. Only its
  public key, common name, organization, DNS names and IP addresses are
  taken: one that asks to be a CA comes out as a server certificate
  like any other. A request with a signature that is not valid is
  refused.
- **Other names.** A request cannot be changed, but the certificate can
  be issued for other names: set `Hostnames`. `ReadNamesFile` reads
  them from the `names` field of a JSON file.

## Inspecting a certificate

```go
info, err := upin.InspectServerCert("certs/server.crt", "box.example.com", "certs/ca.crt")
for _, w := range info.Warnings { ... }
```

Reports the subject, the expiry date and what does not add up: expired,
about to or not valid yet, not covering the hostname, not signed by the given CA.
Nothing is written. The hostname and the CA path are optional.

## Listing, describing and checking certificates

```go
list, err := upin.ListCertsInFile("certs/server.crt") // or ListCertsInDir("certs")
for _, e := range list.Entries {
    d := upin.DescribeCert(e.Cert)
    fmt.Println(d.Subject, d.NotAfter, d.Names, e.HasKey)

    warnings, err := upin.CheckCert(e.Cert, upin.CertCheck{
        Hostname: "box.example.com",
        CAPath:   "certs/ca.crt",
    })
}
```

- **Listing.** `ListCertsInFile` reads PEM, with one or more
  certificates, or DER; the content decides, not the extension. A file
  without any is an error. `ListCertsInDir` reads every file of a
  folder, not its subfolders, and passes over those that hold no
  certificate or are over 1 MiB. What is there and cannot be read is
  in `list.Skipped`, with the reason. PKCS#12 files go there too: they
  need a password (`ErrNeedsPassword`).
- **Describing.** `DescribeCert` returns the subject, issuer, names,
  dates, serial, key, usages and fingerprints, ready to print.
- **Checking.** `CheckCert` returns one sentence for each thing that
  does not add up; none means the certificate is good for what was
  asked. The dates are always checked. The rest, only when its field
  is set:

| Field | The certificate has to |
|---|---|
| `Hostname` | cover that DNS name or IP address |
| `CA` or `CAPath` | be signed directly by that CA |
| `Roots`, `SystemTrust` | chain up to one of those roots, or to one the system trusts |
| `Key` | belong to that private key |
| `Margin` | not expire sooner than this (30 days by default) |

`Intermediates` are extra certificates to build the chain with. A
`CAPath` that cannot be read is an error, `ErrBadCA`, not a warning.
With `IgnoreBadCA` the other checks are still made, and their warnings
come back together with that error.

### From a running server

```go
list, err := upin.ListCertsOfServer(ctx, "box.example.com:443", "")

list, warnings, err := upin.CheckServer(ctx, "box.example.com", "", upin.CertCheck{
    Hostname:    "box.example.com",
    SystemTrust: true,
})
```

`ListCertsOfServer` reads the chain a TLS server presents, without
verifying it, so that an expired or private one can be seen too.
`CheckServer` checks the first certificate with the rest as
intermediates. The last string is the name asked for in the handshake,
the host when empty. The deadline is the one of the context.

## The system trust store

```go
upin.InstallCATrustStore("certs/ca.crt")
upin.RemoveCATrustStore("certs/ca.crt")
upin.IsCATrusted("certs/ca.crt")      // bool
upin.CheckCATrusted("certs/ca.crt")   // nil when trusted, else the reason
```

Installing and removing need administrator privileges: an elevated
process on Windows, root on macOS and Linux. Without them nothing is
changed and the error is `ErrNotElevated`; the package never asks for
them on its own. `IsElevated` tells beforehand, and `RunElevated` runs a
program with them and waits for it, after the system asks the user: the
consent prompt on Windows, `sudo` on the others.

They run the tool of each system: `certutil` on Windows, `security` on
macOS, `update-ca-certificates` on Linux, where the file is copied as
`/usr/local/share/ca-certificates/upin-<thumbprint>.crt`.

The trust check runs no external program: it asks the certificate
verifier of the platform, through `crypto/x509` and the system roots.
An expired certificate counts as not trusted.

`ListSystemRoots()` lists the authorities the system trusts. Windows
fetches some public ones only when it needs them, so the list may be
shorter than what it accepts; for one certificate, `CheckCATrusted` is
the answer.

## The hosts file

```go
var hosts upin.HostsFile // the one of the system; Path names another
changed, err := hosts.Set("10.0.0.5", "box.example.com")
changed, err = hosts.Remove("box.example.com")
entries, err := hosts.List()
changed, err = hosts.Replace(entries[0], "10.0.0.9", "box.example.com")
```

`Set` leaves each name once, with that address: entries of the same
family, IPv4 or IPv6, that give it another one are taken out. What does
not have to change is written back byte by byte, and when nothing does
the file is not written, so calling it every time is fine and needs no
privileges. When they are needed and missing, the error is
`ErrNotElevated`.

`Replace` changes one line, the way an editor of the file would: the
entry that `List` gave ends up with another address or other names, in
its place and with its comment, and with no names it is taken out. If the
line is no longer what was read, nothing is written and the error is
`ErrHostsChanged`.

An entry taken out is deleted. With `Comment` it is commented out
instead.

## The Windows certificate store

Windows only; on other systems the browse functions return nothing and
the others an error.

- `ListCertsInStore(location, name)` lists a store, such as `My` or
  `Root`, of the user (`StoreCurrentUser`) or of the machine
  (`StoreLocalMachine`). It only reads.
- `ShowCertInStore(location, name, thumbprint)` opens the dialog Windows
  has for a certificate of a store, and returns when it is closed. It
  only reads: the dialog comes without its buttons to install the
  certificate and to edit its properties.
- `BrowseCertStore()` and `BrowseCertStoreCA()` open the system dialog
  to pick a server certificate, or a CA able to sign, and return its
  thumbprint and subject. A cancelled dialog, or no certificate to
  offer, is `nil, nil`; a dialog that could not be run is an error.
- `ExportCertFromStore(thumbprint, tempPrefix)` writes the certificate
  and its key to a temporary PFX with a random password. Call
  `Cleanup()` on the result. The thumbprint may be written with spaces
  or colons, in either case; one that is not 40 hexadecimal digits is
  refused with `ErrInvalidThumbprint`.

To export, the private key has to be exportable. Browsing and exporting
run PowerShell.
Reading the exported PFX, or a CA straight into memory, is the job of
the `upinpfx` package (see Related).
