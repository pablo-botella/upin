---
mkskill:
  pos: 10
  in: readme
---

# upin

**U**tilities for **P**rivate **I**nfrastructure and **N**ames: a private
PKI toolkit.

The certificate chores of a self-hosted HTTPS server, for Go: create a
private CA, issue the server certificate it signs and keep it stable
across runs, create and sign certificate requests, list and check certificates
from files, running servers or the Windows store, get the CA trusted by
the operating system, and name the server in the hosts file.

```go
ca, err := upin.CreateCA(upin.CAOptions{Dir: "certs", CommonName: "Example CA"})
// certs/ca.crt, certs/ca.key

paths, err := upin.GenerateCerts(upin.CertGenOptions{
    CertsDir:     "certs",
    Organization: "Example",
    Hostnames:    []string{"box.example.com", "192.168.1.20"},
    CACertPath:   ca.Cert,
    CAKeyPath:    ca.Key,
})
// certs/server.crt, certs/server.key

err = upin.InstallCATrustStore(ca.Cert)   // needs elevation
```

No dependencies: the standard library only.
