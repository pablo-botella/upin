---
mkskill:
  pos: 200
  in: ai*
---

# certkit — agent notes

Go package `github.com/pablo-botella/certkit`: certificate chores of a
self-hosted HTTPS server, plus a `certkit` command that wraps them.
One dependency (`software.sslmate.com/src/go-pkcs12`).

Layout — one file per piece:

```
cert.go         GenerateCerts, InspectServerCert (stdlib only)
cert_pfx.go     LoadTLSFromPFX
truststore.go   Install/Remove/IsCATrusted: Windows, macOS, Linux
certstore.go    BrowseCertStore, BrowseCertStoreCA (Windows dialog)
certexport.go   ExportCertFromStore (Windows, temporary PFX)
store_ca.go     LoadCAFromStore (Windows, CA + key in memory)
cmd/certkit     the command: one subcommand per function
```
