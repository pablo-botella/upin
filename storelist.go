package upin

// StoreLocation says whose certificate stores are meant, those of the
// current user or those of the machine.
type StoreLocation int

const (
	StoreCurrentUser StoreLocation = iota
	StoreLocalMachine
)

// String returns the name Windows gives to the location.
func (l StoreLocation) String() string {
	if l == StoreLocalMachine {
		return "LocalMachine"
	}
	return "CurrentUser"
}

// unique leaves one entry of each certificate, the first one.
func (l *CertList) unique() {
	seen := map[string]bool{}
	entries := l.Entries[:0]
	for _, e := range l.Entries {
		if key := string(e.Cert.Raw); !seen[key] {
			seen[key] = true
			entries = append(entries, e)
		}
	}
	l.Entries = entries
}
