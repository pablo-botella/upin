---
mkskill:
  pos: 10
  in: readme
---

# certkit

The certificate chores of a self-hosted HTTPS server, for Go: mint a
private CA and the server certificate it signs, keep both stable across
runs, check a certificate already in place, and get the CA trusted by
the operating system. A `certkit` command does the same from a console.

```go
paths, err := certkit.GenerateCerts(certkit.CertGenOptions{
    CertsDir:     "certs",
    Organization: "Example",
    CAName:       "Example CA",
    Hostname:     "box.example.com",
})
// certs/ca.crt, certs/ca.key, certs/server.crt, certs/server.key

err = certkit.InstallCATrustStore(paths.CACert)   // needs elevation
```

One dependency, `software.sslmate.com/src/go-pkcs12`, for PKCS#12
files. Everything else is the standard library.
