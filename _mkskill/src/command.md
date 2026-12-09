---
mkskill:
  pos: 30
  in: readme
---

## The command

```
go install github.com/pablo-botella/certkit/cmd/certkit@latest
```

```
certkit generate -host box.example.com -dir certs -org Example
certkit inspect -host box.example.com -ca certs/ca.crt certs/server.crt
certkit trust-install certs/ca.crt
```

| Command | What it does |
|---|---|
| `generate` | create or reuse a CA and issue the server certificate |
| `inspect` | report what is wrong with an existing server certificate |
| `trust-install` | install a CA certificate in the system trust store |
| `trust-remove` | remove it |
| `trust-status` | tell whether the system trusts it |
| `store-browse` | pick a certificate from the Windows certificate store (`-ca` for authorities) and print its thumbprint |

`certkit <command> -h` lists the options. `generate` takes the CA from
`-ca-cert` and `-ca-key`, from `-ca-thumbprint` (Windows store), or
from the output folder, creating it when there is none.

Exit status: `0` done, `2` wrong command line, `1` an error **or a
negative answer** — warnings on `inspect`, an untrusted CA on
`trust-status`, nothing picked on `store-browse`.
