---
mkskill:
  pos: 40
  in: readme
---

## Related

| Repository | What it is |
|---|---|
| [upinpfx](https://github.com/pablo-botella/upinpfx) | PKCS#12 files, and a CA with its key from the Windows store |
| [upin-cli](https://github.com/pablo-botella/upin-cli) | the `upin` command: the same operations from a console |

They are separate modules so that this package stays on the standard
library: whoever imports `upin` alone inherits no dependency.
