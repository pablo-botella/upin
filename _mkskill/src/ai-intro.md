---
mkskill:
  pos: 200
  in: ai*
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
